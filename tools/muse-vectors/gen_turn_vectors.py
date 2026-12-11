#!/usr/bin/env python3
"""Generate golden behaviour vectors for reply following (MuseTurn, ReplayScope
and the reply reader) from the pinned Muse Gadget SDK.

Usage:
    python3 tools/muse-vectors/gen_turn_vectors.py \
        --sdk /path/to/muse-gadget-sdk --out tests/vectors/muse/turn_v1.json

The SDK checkout must be at exactly PINNED_COMMIT. ``musegadget.muse_turn`` is
loaded straight from its file (it only needs the standard library). The SDK's
``_ReplyReader`` lives in ``service.py``, which cannot be imported without the
whole client, so its source is cut out of that file with ``ast`` and run
unchanged next to the SDK's ``MuseTurn``.

Every scenario is a list of scripted steps. The runner executes each step on the
SDK's own classes with ``time.monotonic`` replaced by a fake clock, and records
what the SDK returned (events, errors, state) beside the input. The Rust test
replays the same steps and asserts identical results.

Times: every step has ``t``, seconds on the scenario's own clock, which starts at
0.0 (the SDK sees ``BASE + t``).
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import hashlib
import importlib.util
import json
import subprocess
import sys
import types
from pathlib import Path

PINNED_COMMIT = "32258a9ad96e25523be1d6b36817df13ce5606a6"
BASE = 1000.0


def R(text, count):
    """A long repeated string, stored in the vector as a marker both sides expand."""
    return {"$repeat": [text, count]}


def expand(value):
    if isinstance(value, dict):
        if set(value) == {"$repeat"}:
            text, count = value["$repeat"]
            return text * count
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    return value


def long_text(text):
    """Texts over 256 characters are recorded as length and digest."""
    if len(text) <= 256:
        return text
    return {"len": len(text), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}


# --------------------------------------------------------------------------
# Event builders (same shape as the SDK's tests)
# --------------------------------------------------------------------------

def ev(name, message_id=None, *, parent=None, session="chat",
       parent_key="reply_to_message_id", **payload):
    data = {"session_id": session, **payload}
    if message_id is not None:
        data["message_id"] = message_id
    if parent is not None:
        data[parent_key] = parent
    return {"type": "event", "event": name, "payload": data}


def side(name, message_id=None, **kw):
    kw.setdefault("session", "side")
    return ev(name, message_id, **kw)


def side_ack(user_id):
    return {"result": {"message_id": user_id, "session_id": "side", "is_thread": True}}


# --------------------------------------------------------------------------
# Scenario builder
# --------------------------------------------------------------------------

class Scenario:
    def __init__(self, name, kind="turn", scope=None):
        self.data = {"name": name, "kind": kind, "scope": scope, "steps": []}
        self.t = 0.0

    def _add(self, op, t, turn, **fields):
        if t is not None:
            self.t = t
        step = {"op": op, "t": self.t}
        if turn is not None:
            step["turn"] = turn
        step.update(fields)
        self.data["steps"].append(step)
        return self

    # turn
    def new(self, t=0.0, *, turn=None, session_id=None, owns_chat=False, scope=False,
            ignore_until=None):
        return self._add("new_turn", t, turn, session_id=session_id, owns_chat=owns_chat,
                         scope=scope, ignore_parentless_until=ignore_until)

    def feed(self, event, t=None, turn=None):
        return self._add("feed", t, turn, event=event)

    def ack(self, response, t=None, turn=None, follow_up=False):
        return self._add("acknowledge", t, turn, response=response, follow_up=follow_up)

    def expect_follow_up(self, t=None, turn=None):
        return self._add("expect_follow_up", t, turn)

    def abandon(self, message_id, t=None, turn=None):
        return self._add("abandon_reply", t, turn, message_id=message_id)

    def retire(self, t=None, turn=None):
        return self._add("retire", t, turn)

    def query(self, t, turn=None):
        return self._add("query", t, turn)

    # scope / static
    def scope_retire_request(self, response, t=None):
        return self._add("scope_retire_request", t, None, response=response)

    def scope_observe_idle(self, event, session_id, t=None):
        return self._add("scope_observe_idle", t, None, event=event, session_id=session_id)

    def event_ids(self, event, include_parents=True, t=None):
        return self._add("event_ids", t, None, event=event, include_parents=include_parents)

    def transcript(self, value, message_id=None, t=None):
        return self._add("transcript_text", t, None, value=value, message_id=message_id)

    # reader
    def reader(self, t=0.0, *, session_id="main"):
        return self._add("new_reader", t, None, session_id=session_id)

    def take(self, event, t=None):
        return self._add("take", t, None, event=event)

    def rack(self, response, fresh=False, t=None):
        return self._add("reader_acknowledge", t, None, response=response, fresh=fresh)


SCENARIOS: list[Scenario] = []


def scenario(name, **kw) -> Scenario:
    s = Scenario(name, **kw)
    SCENARIOS.append(s)
    return s


def shared(s, *, t=0.0, turn=None, **options):
    s.new(t, turn=turn, session_id="chat", **options)
    s.ack({"result": {"message_id": "u1", "session_id": "chat"}}, t, turn=turn)
    return s


def side_turn(s, *, t=0.0, turn=None, user_id="u1", scope=False):
    s.new(t, turn=turn, session_id="side", owns_chat=True, scope=scope)
    s.ack(side_ack(user_id), t, turn=turn)
    return s


# --------------------------------------------------------------------------
# Turn scenarios: the SDK's tests/test_muse_turn.py, then more
# --------------------------------------------------------------------------

def build_turn_scenarios():
    # --- ported from test_muse_turn.py ---------------------------------
    s = scenario("held_events_returned_by_acknowledge_in_order")
    s.new(0, session_id="chat")
    s.feed(ev("delta.text_append", "r1", parent="u1", text="Hel"), 1)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="lo"), 2)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Hello."), 3)
    s.ack({"result": {"message_id": "u1"}}, 4)

    s = scenario("acknowledgement_teaches_unknown_session")
    s.new(0)
    s.ack({"message_id": "u1", "session_id": "learned"}, 1)
    s.feed(ev("delta.message_done", "r1", parent="u1", session="other", content="No"), 2)
    s.feed(ev("delta.message_done", "r1", parent="u1", session="learned", content="Yes"), 3)

    s = scenario("other_chats_requests_and_event_kinds_dropped")
    shared(s)
    for raw in [
        ev("delta.message_done", "r1", parent="u1", session="phone-chat", content="Other chat"),
        ev("delta.message_done", "r2", parent="someone-else", content="Other request"),
        ev("message.assistant", "u1", parent="u1", role="user", content="My own question"),
        ev("message.tool", "t1", parent="u1", content="Tool output"),
        {"type": "ack", "payload": {"message_id": "r3"}},
        {"type": "event", "event": "delta.message_done", "payload": None},
        {"type": "event", "event": "delta.message_done", "payload": ["x"]},
        {"event": "delta.message_done", "payload": {"session_id": "chat", "message_id": "r4"}},
    ]:
        s.feed(raw, 1)

    s = scenario("parentless_reply_on_shared_chat_is_read_but_not_bound")
    shared(s)
    s.feed(ev("delta.message_done", "r1", content="Hi"), 1)
    s.feed(ev("delta.message_done", "r2", parent="r1", content="More"), 2)

    s = scenario("parentless_replies_inside_ignore_window_stay_ignored")
    shared(s, ignore_until=60)
    s.feed(ev("delta.message_done", "stop-answer", content="Stopped."), 1)
    s.feed(ev("delta.message_done", "stop-answer", parent="u1", content="Stopped."), 2)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer"), 3)
    s.feed(ev("delta.message_done", "late", content="After the window"), 61)
    s.feed(ev("delta.message_done", "stop-answer", content="Still ignored"), 62)

    s = scenario("ignore_window_exact_boundary")
    shared(s, ignore_until=10)
    s.feed(ev("delta.message_done", "a", content="At the boundary"), 10)

    s = scenario("reply_first_seen_answering_another_request_stays_dropped")
    shared(s)
    s.feed(ev("delta.text_append", "r2", parent="someone-else", text="Other "), 1)
    s.feed(ev("delta.text_append", "r2", text="answer"), 2)
    s.feed(ev("delta.message_done", "r2", parent="r2", content="Other answer"), 3)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Mine"), 4)

    s = scenario("reply_and_status_text_lose_control_characters")
    shared(s)
    s.feed(ev("agent.status", parent="u1", activity_code="working",
              activity_text="Look\x1b[2Jing\r"), 1)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="Red \x1b[31malert\x07\n"), 2)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Done\x9b\x00.\tOK\n"), 3)
    s.feed(ev("agent.status", parent="u1", activity_code="working",
              activity_text="\x00\x08\x0b\x0c\x1f\x7f\x80\x9fkeep\ttab\nnl ¡"), 4)

    s = scenario("replays_of_an_earlier_turn_never_reach_the_next_one", scope={})
    side_turn(s, turn="first", scope=True)
    s.feed(side("task.status", task_id="t1", status="running"), 1, turn="first")
    s.feed(side("delta.message_done", "r1", content="First answer"), 2, turn="first")
    s.retire(3, turn="first")
    side_turn(s, t=4, turn="second", user_id="u2", scope=True)
    s.feed(side("delta.message_done", "r1", content="First answer"), 5, turn="second")
    s.feed(side("task.status", task_id="t1", status="completed"), 6, turn="second")
    s.feed(side("delta.message_done", "r9", parent="u1", content="Late"), 7, turn="second")
    s.feed(side("delta.message_done", "r2", content="Second answer"), 8, turn="second")

    s = scenario("retired_stop_request_and_idle_events_are_replays", scope={})
    s.scope_retire_request({"result": {"message_id": "stop-1"}}, 0)
    s.scope_observe_idle(side("agent.status", "w1", activity_code="working"), "side", 0)
    side_turn(s, user_id="u2", scope=True)
    s.feed(side("delta.message_done", "r1", parent="stop-1", content="Stopped"), 1)
    s.feed(side("agent.status", "w1", activity_code="working"), 2)

    s = scenario("linked_status_reported_unlinked_only_marks_busy")
    shared(s)
    s.feed(ev("agent.status", activity_code="working", activity_text="Searching web"), 1)
    s.feed(ev("agent.status", parent="u1", activity_code="dancing", activity_text="Searching web"), 2)
    s.feed(ev("agent.status", parent="u1", activity_code="idle", activity_text=7), 3)

    s = scenario("side_chat_status_needs_no_parent")
    side_turn(s)
    s.feed(side("agent.status", activity_code="researching", activity_text="Comparing options"), 1)

    s = scenario("task_finished_after_the_reply_completes_at_once")
    shared(s)
    s.feed(ev("delta.message_start", "r1", parent="u1"), 1)
    s.query(11)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer"), 12)
    s.query(14.9)
    s.query(15.01)
    s.feed(ev("task.status", parent="u1", status="completed"), 20)
    s.query(20)

    s = scenario("task_finished_before_the_reply_waits_for_late_text")
    shared(s)
    s.feed(ev("task.status", parent="u1", status="completed"), 1)
    s.query(3.9)
    s.query(4.01)
    s.feed(ev("delta.message_start", "r1", parent="u1"), 10)
    s.query(20)
    s.feed(ev("delta.message_done", "r1", parent="u1", content=" "), 21)
    s.query(21.9)
    s.query(22.01)
    s.feed(ev("task.status", parent="u1", status="completed"), 30)

    s = scenario("busy_agent_holds_the_turn_open_past_the_quiet_period")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer"), 1)
    s.feed(ev("agent.status", parent="u1", activity_code="working"), 2)
    s.query(62)
    s.feed(ev("agent.status", parent="u1", activity_code="idle"), 63)
    s.query(66.01)

    s = scenario("side_chat_finishes_when_its_last_running_task_does")
    side_turn(s)
    s.feed(side("task.status", task_id="startup", status="completed"), 1)
    s.feed(side("task.status", task_id="root", status="running"), 2)
    s.feed(side("task.status", task_id="sub", status="running"), 3)
    s.feed(side("task.status", task_id="sub", status="cancelled"), 4)
    s.feed(side("task.status", task_id="root", status="completed"), 5)
    s.query(5)

    s = scenario("follow_up_without_own_reply_waits_for_later_task_or_long_quiet")
    side_turn(s)
    s.feed(side("task.status", task_id="t1", status="running"), 1)
    s.expect_follow_up(2)
    s.ack(side_ack("u2"), 3, follow_up=True)
    s.feed(side("delta.message_done", "r1", parent="u1", content="Answer one"), 4)
    s.feed(side("task.status", task_id="t1", status="completed"), 5)
    s.query(34.9)
    s.query(35.01)
    s.feed(side("task.status", task_id="t2", status="running"), 40)
    s.query(100)
    s.feed(side("task.status", task_id="t2", status="completed"), 101)
    s.query(101)

    s = scenario("display_text_waits_for_readiness_and_text_after_done_is_ignored")
    shared(s)
    s.feed(ev("message.assistant", "r1", parent="u1", content="Draft", display_text_ready=False), 1)
    s.feed(ev("message.assistant", "r1", parent="u1", display_text="Final"), 2)
    s.feed(ev("delta.text_append", "r1", parent="u1", text=" extra"), 3)

    s = scenario("completed_message_reads_text_from_structured_transcript")
    transcript = {"messages": [
        {"id": "r0", "role": "assistant", "content": [{"type": "text", "text": "Prior answer"}]},
        {"id": "r1", "role": "assistant", "content": [{"type": "text", "text": "Current answer"}]},
    ]}
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", transcript=transcript), 1)

    s = scenario("abandoned_reply_counts_as_done")
    shared(s)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="{broken"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.query(12)
    s.abandon("r1", 12)
    s.query(12)
    s.abandon("nope", 13)

    for i, (session, owns, response) in enumerate([
        ("side", True, {"result": {"message_id": "u1", "session_id": "chat", "is_thread": True}}),
        ("side", True, {"result": {"message_id": "u1", "session_id": "side", "is_thread": False}}),
        ("side", True, {"result": {"message_id": "u1", "session_id": "side"}}),
        ("side", True, {"result": {"message_id": "u1", "session_id": "side", "is_thread": 1}}),
        (None, True, {"result": {"message_id": "u1", "session_id": "side", "is_thread": True}}),
        ("chat", False, {"message_id": ""}),
        ("chat", False, {"result": {}}),
        ("chat", False, {"result": 5}),
        ("chat", False, {"result": None}),
        ("chat", False, {"message_id": 7, "reply_to_message_id": []}),
        ("side", True, {"result": {"message_id": "x" * 513, "session_id": "side", "is_thread": True}}),
        ("chat", False, {"result": {"message_id": "x" * 513}}),
        ("chat", False, {"result": {"reply_to_message_id": "u0"}}),
        ("chat", False, {"message_id": "u1", "session_id": "elsewhere"}),
    ]):
        s = scenario(f"unusable_acknowledgement_{i:02d}")
        s.new(0, session_id=session, owns_chat=owns)
        s.ack(response, 1)
        s.feed(ev("delta.message_done", "r1", parent="u1", session="side", content="x"), 2)

    s = scenario("held_events_are_bounded")
    s.new(0, session_id="chat")
    for i in range(65):
        s.feed(ev("delta.message_start", "r1", parent="u1"), 1 + i)
    s.ack({"result": {"message_id": "u1"}}, 100)

    s = scenario("held_text_is_bounded")
    s.new(0, session_id="chat")
    s.feed(ev("delta.text_append", "r1", parent="u1", text=R("é", 33000)), 1)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="ok"), 2)

    s = scenario("held_text_sums_all_text_fields")
    s.new(0, session_id="chat")
    s.feed(ev("delta.text_append", "r1", parent="u1", text=R("a", 20000), content=R("b", 20000)), 1)
    s.feed(ev("message.assistant", "r1", parent="u1", display_text=R("c", 20000), transcript=R("d", 4000)), 2)
    s.feed(ev("message.assistant", "r1", parent="u1", display_text=R("e", 20000), content=7), 3)

    s = scenario("reply_text_is_bounded")
    shared(s)
    s.feed(ev("delta.text_append", "r1", parent="u1", text=R("é", 33000)), 1)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="ok"), 2)
    s.feed(ev("delta.text_append", "r2", parent="u1", text=R("a", 65536)), 3)
    s.feed(ev("delta.text_append", "r2", parent="u1", text="a"), 4)
    s.feed(ev("delta.message_done", "r3", parent="u1", content=R("z", 65537)), 5)
    s.feed(ev("delta.message_done", "r4", parent="u1", content=R("z", 65536)), 6)

    s = scenario("streamed_text_over_limit_even_when_final_text_is_short")
    shared(s)
    for i in range(3):
        s.feed(ev("delta.text_append", "r1", parent="u1", text=R("a", 30000)), 1 + i)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="short"), 5)

    transcript_cases = [
        {"messages": [
            {"role": "user", "content": [{"type": "text", "text": "Question"}]},
            {"role": "tool", "content": [{"type": "text", "text": "Private tool data"}]},
            {"role": "assistant", "content": [
                {"type": "text", "text": "Hello."},
                {"type": "image", "text": "Do not read this"},
                {"type": "text", "text": "Goodbye."},
            ]},
        ]},
        "plain string", "", None, 5, True, [], [{"role": "assistant"}], {},
        {"messages": None}, {"messages": "x"}, {"messages": []},
        {"messages": [None, 3, "x", {"role": "assistant", "content": "str"}]},
        {"messages": [{"role": "assistant", "content": [{"type": "text", "text": 5}, "x", None]}]},
        {"messages": [{"role": "assistant", "id": "a", "content": [{"type": "text", "text": "A"}]},
                      {"role": "assistant", "id": "b", "content": [{"type": "text", "text": "B1"},
                                                                   {"type": "text", "text": "B2"}]}]},
        {"messages": [{"role": "assistant", "content": [{"type": "text", "text": "no id"}]}]},
        {"messages": [{"role": "assistant", "content": {"type": "text", "text": "dict"}}]},
        {"messages": [{"role": "assistant", "content": []}]},
    ]
    s = scenario("transcript_text_forms")
    for value in transcript_cases:
        s.transcript(value, None, 0)
    for mid in ("a", "b", "c", ""):
        s.transcript(transcript_cases[14], mid, 0)
        s.transcript(transcript_cases[15], mid, 0)

    # Shared-chat status events about another request must change nothing.
    for parent_key in ("reply_to_message_id", "parent_message_id"):
        for k, (name, payload) in enumerate([
            ("task.status", {"status": "completed"}),
            ("task.status", {"status": "running"}),
            ("agent.status", {"activity_code": "idle"}),
            ("agent.status", {"activity_code": "working"}),
        ]):
            for finished in (False, True):
                s = scenario(f"shared_unrelated_status_{parent_key[:5]}_{k}_{int(finished)}")
                shared(s)
                s.feed(ev("task.status", parent="u1",
                          status="completed" if finished else "running"), 1)
                s.feed(ev(name, parent="another-request", parent_key=parent_key, **payload), 2)
                s.query(2)

    s = scenario("shared_unrelated_status_held_before_ack_is_ignored")
    s.new(0, session_id="chat")
    s.feed(ev("task.status", parent="u1", status="running"), 1)
    s.feed(ev("task.status", parent="another-request", status="completed"), 2)
    s.ack({"message_id": "u1"}, 3)

    s = scenario("shared_parentless_status_keeps_legacy_behaviour")
    shared(s)
    s.feed(ev("task.status", status="running"), 1)
    s.feed(ev("task.status", status="completed"), 2)
    s.query(2)

    s = scenario("shared_status_can_reference_a_bound_reply")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer"), 1)
    s.feed(ev("agent.status", parent="r1", activity_code="working"), 2)
    s.feed(ev("task.status", parent="r1", status="completed"), 3)
    s.query(3)

    s = scenario("shared_foreign_parent_overrides_a_known_reply_id")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer"), 1)
    s.feed(ev("task.status", parent="u1", status="running"), 2)
    s.feed(ev("task.status", "r1", parent="another-request", status="completed"), 3)

    s = scenario("shared_unrelated_status_does_not_release_follow_up")
    shared(s)
    s.expect_follow_up(1)
    s.ack({"message_id": "u2"}, 2, follow_up=True)
    s.feed(ev("task.status", parent="another-request", status="completed"), 3)
    s.query(13)
    s.feed(ev("task.status", parent="u2", status="completed"), 14)
    s.query(14)

    s = scenario("not_complete_before_first_acknowledgement")
    s.new(0, session_id="chat")
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.query(62)
    s.ack({"message_id": "u1"}, 63)
    s.query(63)
    s.query(64.01)

    s = scenario("pending_follow_up_holds_a_finished_turn_open")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer one"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.query(2)
    s.query(3.01)
    s.expect_follow_up(10)
    s.query(70)
    s.feed(ev("delta.text_append", "r2", parent="u2", text="Answer"), 71)
    s.feed(ev("delta.message_done", "r2", parent="u2", content="Answer two"), 72)
    s.feed(ev("task.status", parent="u2", status="completed"), 73)
    s.query(133)
    s.ack({"message_id": "u2"}, 134, follow_up=True)
    s.query(134)
    s.query(134.9)
    s.query(135.01)

    s = scenario("acknowledged_follow_up_completes_on_its_own_replies")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Answer one"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.expect_follow_up(3)
    s.ack({"message_id": "u2"}, 4, follow_up=True)
    s.query(33.9)
    s.query(64)
    s.feed(ev("delta.text_append", "r2", parent="u2", text="Answer"), 65)
    s.query(125)
    s.feed(ev("delta.message_done", "r2", parent="u2", content="Answer two"), 126)
    s.query(128.9)
    s.query(129.01)
    s.feed(ev("task.status", parent="u2", status="completed"), 130)
    s.query(130)
    s.query(131.01)

    s = scenario("side_chat_pending_follow_up_waits_for_the_follow_up_task")
    side_turn(s)
    s.feed(side("task.status", task_id="t1", status="running"), 1)
    s.feed(side("delta.message_done", "r1", content="Answer one"), 2)
    s.feed(side("task.status", task_id="t1", status="completed"), 3)
    s.query(3)
    s.expect_follow_up(4)
    s.feed(side("task.status", task_id="t2", status="running"), 5)
    s.feed(side("delta.message_done", "r2", content="Answer two"), 6)
    s.feed(side("task.status", task_id="t2", status="completed"), 7)
    s.query(67)
    s.ack(side_ack("u2"), 68, follow_up=True)
    s.query(68)
    s.query(69.01)

    s = scenario("unready_row_for_a_done_reply_does_not_answer_a_follow_up")
    side_turn(s)
    s.expect_follow_up(1)
    s.ack(side_ack("u2"), 2, follow_up=True)
    s.feed(side("delta.message_done", "r2", content="Answer"), 3)
    s.query(100)  # u2 still unanswered: 30 s quiet passes, so complete
    s.feed(side("message.assistant", "r2", parent="u2", content="Answer",
                display_text_ready=False), 4)
    s.query(4)
    s.query(34.01)
    s.feed(side("message.assistant", "r2", parent="u2", display_text="Answer"), 35)
    s.query(35)
    s.query(38.01)

    # --- extra: dedicated side chat, replay scope across two turns -------
    s = scenario("side_chat_two_turns_parents_replay_across_turns", scope={})
    side_turn(s, turn="one", scope=True)
    s.feed(side("agent.status", "m-status", activity_code="thinking", activity_text="Hmm"), 1, turn="one")
    s.feed(side("task.status", task_id="task-1", status="running"), 2, turn="one")
    s.feed(side("delta.message_start", "a1"), 3, turn="one")
    s.feed(side("delta.text_append", "a1", text="First"), 4, turn="one")
    s.feed(side("delta.message_done", "a1", content="First."), 5, turn="one")
    s.feed(side("task.status", task_id="task-1", status="completed"), 6, turn="one")
    s.query(7, turn="one")
    s.retire(7, turn="one")
    side_turn(s, t=10, turn="two", user_id="u2", scope=True)
    # Replays carrying earlier ids, as own id or as parent, never reach turn two.
    s.feed(side("delta.message_done", "a1", content="First."), 11, turn="two")
    s.feed(side("task.status", task_id="task-1", status="completed"), 12, turn="two")
    s.feed(side("delta.message_done", "a2", parent="u1", content="Reply to old user"), 13, turn="two")
    s.feed(side("delta.message_done", "a3", parent="a1", content="Reply to old reply"), 14, turn="two")
    s.feed(side("delta.message_done", "a4", parent="u2", content="Fresh, parent authorized"), 15, turn="two")
    s.feed(side("task.status", task_id="task-2", status="running"), 16, turn="two")
    s.feed(side("task.status", task_id="task-2", status="completed"), 17, turn="two")
    s.query(17, turn="two")

    s = scenario("side_chat_second_turn_replays_held_before_acknowledgement", scope={})
    side_turn(s, turn="one", scope=True)
    s.feed(side("delta.message_done", "a1", content="First."), 1, turn="one")
    s.retire(2, turn="one")
    s.new(3, turn="two", session_id="side", owns_chat=True, scope=True)
    s.feed(side("delta.message_done", "a1", content="First."), 4, turn="two")
    s.feed(side("delta.message_done", "a2", parent="u1", content="Old parent"), 5, turn="two")
    s.feed(side("delta.message_done", "a3", content="New"), 6, turn="two")
    s.ack(side_ack("u2"), 7, turn="two")
    s.retire(8, turn="two")
    s.new(9, turn="three", session_id="side", owns_chat=True, scope=True)
    s.ack(side_ack("u3"), 9, turn="three")
    s.feed(side("delta.message_done", "a3", content="New"), 10, turn="three")
    s.feed(side("delta.message_done", "a5", parent="u2", content="Parent of turn two"), 11, turn="three")
    s.feed(side("delta.message_done", "a6", content="Brand new"), 12, turn="three")

    s = scenario("side_chat_without_scope_sees_everything")
    side_turn(s)
    s.feed(side("delta.message_done", "r1", content="One"), 1)
    s.feed(side("delta.message_done", "r2", parent="whoever", content="Two"), 2)
    s.feed(side("delta.message_done", "r3", parent="r3", content="Three"), 3)
    s.feed(side("delta.message_done", "r4", parent="u1", content="Four"), 4)
    s.feed(side("delta.message_done", "r5", parent="r4", content="Five"), 5)

    s = scenario("side_chat_event_session_from_top_level_and_wrong_session")
    side_turn(s)
    s.feed({"type": "event", "event": "delta.message_done", "session_id": "side",
            "payload": {"message_id": "r1", "content": "Top-level session"}}, 1)
    s.feed({"type": "event", "event": "delta.message_done", "session_id": "other",
            "payload": {"message_id": "r2", "content": "Wrong"}}, 2)
    s.feed({"type": "event", "event": "delta.message_done", "session_id": "other",
            "payload": {"session_id": "side", "message_id": "r3", "content": "Payload wins"}}, 3)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"message_id": "r4", "content": "No session at all"}}, 4)
    s.feed({"type": "event", "event": "delta.message_done", "session_id": 0,
            "payload": {"session_id": "", "message_id": "r5", "content": "Falsy"}}, 5)
    s.feed({"type": "event", "event": "delta.message_done", "session_id": ["side"],
            "payload": {"message_id": "r6", "content": "Not a string"}}, 6)

    s = scenario("owns_chat_without_session_id_drops_everything")
    s.new(0, session_id=None, owns_chat=True)
    s.feed(side("delta.message_done", "r1", content="x"), 1)
    s.query(1)

    # --- extra: shared main chat with foreign parents --------------------
    s = scenario("shared_chat_foreign_parent_then_parentless_continuation_dropped")
    shared(s)
    s.feed(ev("delta.message_start", "x1", parent="someone"), 1)
    s.feed(ev("delta.text_append", "x1", text="no parent now"), 2)
    s.feed(ev("delta.message_done", "x1", parent="x1", content="self parent"), 3)
    s.feed(ev("delta.message_start", "r1", parent="u1"), 4)
    s.feed(ev("delta.message_start", "r2", parent="r1"), 5)
    s.feed(ev("delta.message_done", "r2", parent="r1", content="chained"), 6)
    s.feed(ev("delta.message_done", "r3", parent="r2", content="chained deeper"), 7)
    s.feed(ev("delta.message_done", "r4", parent="x1", content="chained to dropped"), 8)

    s = scenario("shared_chat_reply_loses_bound_when_a_later_event_names_unbound_parent")
    shared(s)
    s.feed(ev("delta.message_start", "r1"), 1)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="a"), 2)
    s.feed(ev("delta.text_append", "r1", text="b"), 3)
    s.feed(ev("delta.text_append", "r1", parent="r1", text="c"), 4)
    s.feed(ev("agent.status", parent="r1", activity_code="working"), 5)

    s = scenario("shared_chat_agent_status_foreign_parent_does_not_touch_activity")
    shared(s)
    s.feed(ev("agent.status", parent="u1", activity_code="thinking", activity_text="mine"), 1)
    s.feed(ev("agent.status", parent="other", activity_code="speaking", activity_text="theirs"), 2)
    s.feed(ev("agent.status", activity_code="listening", activity_text="parentless"), 3)
    s.feed(ev("agent.status", parent=5, activity_code="planning"), 5)
    s.feed(ev("agent.status", parent=0, activity_code="idle", activity_text="falsy parent"), 6)

    s = scenario("shared_chat_follow_up_then_second_answer")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="One"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.query(2)
    s.expect_follow_up(3)
    s.ack({"result": {"message_id": "u2"}}, 4, follow_up=True)
    s.query(4)
    s.feed(ev("delta.message_done", "r2", parent="u2", content="Two"), 5)
    s.query(5)
    s.query(8.01)
    s.feed(ev("task.status", parent="u2", status="completed"), 9)
    s.query(9)
    s.query(10.01)

    s = scenario("shared_chat_follow_up_ack_without_expect_and_repeated")
    shared(s)
    s.ack({"result": {"message_id": "u2", "reply_to_message_id": "u1x"}}, 1, follow_up=True)
    s.ack({"result": {"message_id": "u3"}}, 2, follow_up=True)
    s.feed(ev("delta.message_done", "r1", parent="u3", content="Three"), 3)
    s.feed(ev("delta.message_done", "r2", parent="u2", content="Two"), 4)
    s.feed(ev("delta.message_done", "r3", parent="u1x", content="Reply parent"), 5)
    s.feed(ev("delta.message_done", "r4", parent="u1", content="Old"), 6)
    s.query(100)
    s.ack({"result": {"message_id": "u9"}}, 101)  # non-follow-up replaces the ids
    s.feed(ev("delta.message_done", "r5", parent="u2", content="Dropped"), 102)
    s.feed(ev("delta.message_done", "r6", parent="u9", content="Kept"), 103)

    s = scenario("owns_chat_follow_up_with_wrong_session_still_merges_ids_before_failing")
    side_turn(s)
    s.expect_follow_up(1)
    s.ack({"result": {"message_id": "u2", "session_id": "elsewhere", "is_thread": True}}, 2, follow_up=True)
    s.query(2)
    s.query(40)
    s.feed(side("delta.message_done", "r1", content="x"), 41)

    # --- extra: terminal statuses ---------------------------------------
    for status in ("completed", "failed", "errored", "cancelled", "canceled", "done", "success",
                   "COMPLETED", "running", "queued", "idle", "", None, 5):
        s = scenario(f"shared_task_status_{status!r}".replace("'", ""))
        shared(s)
        s.feed(ev("task.status", parent="u1", status="running"), 1)
        s.feed(ev("task.status", parent="u1", status=status), 2)
        s.query(2)
        s.feed(ev("task.status", parent="u1", status="completed"), 3)
        s.query(3)
        s = scenario(f"side_task_status_{status!r}".replace("'", ""))
        side_turn(s)
        s.feed(side("task.status", task_id="t1", status="running"), 1)
        s.feed(side("task.status", task_id="t1", status=status), 2)
        s.query(2)
        s.feed(side("task.status", task_id="t1", status="completed"), 3)
        s.query(3)

    s = scenario("side_terminal_status_for_unknown_task_ignored_unless_linked")
    side_turn(s)
    s.feed(side("task.status", task_id="zz", status="completed"), 1)
    s.feed(side("task.status", status="failed"), 2)
    s.feed(side("task.status", task_id="zz", parent="u1", status="completed"), 3)
    s.feed(side("task.status", task_id="zy", parent="u9", status="failed"), 4)

    s = scenario("side_running_task_marks_busy_even_with_idle_activity")
    side_turn(s)
    s.feed(side("task.status", task_id="t1", status="running"), 1)
    s.feed(side("agent.status", activity_code="idle"), 2)
    s.query(100)
    s.feed(side("task.status", task_id="t1", status="failed"), 101)
    s.query(101)
    s.feed(side("task.status", task_id="t3", status="running", activity_code="working"), 102)
    s.feed(side("task.status", task_id="t3", status="completed", activity_code="working"), 103)

    s = scenario("task_status_with_activity_code_and_empty_task_id")
    side_turn(s)
    s.feed(side("task.status", task_id="", status="running"), 1)
    s.feed(side("task.status", task_id=3, status="running"), 2)
    s.feed(side("task.status", task_id="", status="completed"), 3)
    s.query(3)

    # --- extra: agent.status activity codes -----------------------------
    s = scenario("agent_status_activity_codes")
    shared(s)
    for k, code in enumerate(["working", "responding", "idle", "online", "thinking", "researching",
                              "planning", "listening", "speaking", "processing", "generating",
                              "executing", "dancing", "", "completed", "cancelled", "Working", None, 9]):
        s.feed(ev("agent.status", parent="u1", activity_code=code, activity_text="t"), 1 + k)
    s.feed(ev("agent.status", parent="u1", status="running"), 30)
    s.feed(ev("agent.status", parent="u1", status="idle"), 31)
    s.feed(ev("agent.status", parent="u1", status="completed"), 32)
    s.feed(ev("agent.status", parent="u1", status=""), 33)
    s.feed(ev("agent.status", parent="u1"), 34)
    s.feed(ev("agent.status", parent="u1", activity_code="working", activity_text="tail"), 35)
    s.feed(ev("task.status", parent="u1", status="completed"), 36)
    s.feed(ev("agent.status", parent="u1", activity_code="working", activity_text="after finish"), 37)
    s.query(37)

    # --- extra: id extraction and size limits ---------------------------
    s = scenario("event_ids_extraction")
    for event in [
        ev("delta.message_done", "m1", parent="p1", id="i1", task_id="t1"),
        ev("delta.message_done", "m1", parent="p1", id="i1", task_id="t1", parent_message_id="p2"),
        {"type": "event", "message_id": "top", "payload": {"message_id": "m2"}},
        {"type": "event", "message_id": "top", "payload": {}},
        {"type": "event", "message_id": "top", "payload": "x"},
        {"type": "event", "message_id": "top"},
        {"type": "event", "payload": {"message_id": "", "id": 5, "task_id": ["t"]}},
        {"type": "event", "payload": {"message_id": "é" * 512}},
        {"type": "event", "payload": {"message_id": "x" * 513}},
        {"type": "event", "payload": {"task_id": "x" * 600}},
        {"type": "event", "payload": {"reply_to_message_id": "x" * 513}},
        {"type": "event", "message_id": "x" * 513, "payload": {}},
        {"type": "event", "payload": {"message_id": "é" * 513}},
        {"type": "event", "payload": {"message_id": "same", "id": "same", "task_id": "same"}},
    ]:
        s.event_ids(event, True, 0)
        s.event_ids(event, False, 0)

    s = scenario("oversized_identifier_on_a_dedicated_chat_is_an_error")
    side_turn(s)
    s.feed(side("delta.message_done", "r1", content="ok"), 1)
    s.feed(side("delta.message_done", "é" * 512, content="2-byte chars count once"), 2)
    s.feed(side("delta.message_done", "x" * 513, content="too long"), 3)
    s.feed(side("delta.message_done", "r2", parent="p" * 513, content="long parent"), 4)

    s = scenario("oversized_identifier_on_a_shared_chat_is_not_inspected")
    shared(s)
    s.feed(ev("delta.message_done", "x" * 513, parent="u1", content="fine"), 1)

    s = scenario("observed_ids_are_bounded")
    side_turn(s)
    for i in range(257):
        s.feed(side("task.status", task_id=f"t{i}", status="running"), 1 + i)
    s.query(300)

    s = scenario("too_many_messages_for_one_request")
    shared(s)
    for i in range(33):
        s.feed(ev("delta.message_done", f"r{i}", parent="u1", content=f"m{i}"), 1 + i)
    s.feed(ev("delta.message_done", "r0", parent="u1", content="existing still updates"), 40)

    s = scenario("ignored_messages_are_bounded")
    shared(s)
    s.feed(ev("delta.message_start", "first", parent="foreign"), 1)
    for i in range(255):
        s.feed(ev("delta.message_start", f"ig{i}", parent="foreign"), 2 + i)
    s.feed(ev("delta.message_done", "first", content="still ignored (256 held)"), 300)
    s.feed(ev("delta.message_start", "ig-extra", parent="foreign"), 301)
    s.feed(ev("delta.message_done", "first", content="evicted, parentless accepted"), 302)
    s.feed(ev("delta.message_done", "ig0", content="evicted too"), 303)
    s.feed(ev("delta.message_done", "ig254", content="still ignored"), 304)

    s = scenario("ignored_message_reignored_moves_to_the_end")
    shared(s)
    s.feed(ev("delta.message_start", "A", parent="foreign"), 1)
    s.feed(ev("delta.message_start", "B", parent="foreign"), 2)
    for i in range(254):
        s.feed(ev("delta.message_start", f"f{i}", parent="foreign"), 3 + i)
    s.feed(ev("delta.message_done", "A", content="touch A"), 300)  # A re-ignored, moves to the end
    s.feed(ev("delta.message_start", "g", parent="foreign"), 301)  # evicts B (oldest), not A
    s.feed(ev("delta.message_done", "B", content="B accepted"), 302)
    s.feed(ev("delta.message_done", "A", content="A still ignored"), 303)

    s = scenario("message_id_sources_and_rejected_ids")
    shared(s)
    s.feed({"type": "event", "event": "delta.message_done", "message_id": "top",
            "payload": {"session_id": "chat", "reply_to_message_id": "u1", "content": "top-level id"}}, 1)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"session_id": "chat", "id": "by-id", "reply_to_message_id": "u1", "content": "id key"}}, 2)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"session_id": "chat", "message_id": "pm", "id": "pi", "message": "x",
                        "reply_to_message_id": "u1", "content": "message_id wins"}}, 3)
    for k, mid in enumerate(["", None, 5, ["x"], {"a": 1}, True, 0]):
        s.feed({"type": "event", "event": "delta.message_done",
                "payload": {"session_id": "chat", "message_id": mid, "reply_to_message_id": "u1",
                            "content": f"bad{k}"}}, 4 + k)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"session_id": "chat", "message_id": 5, "id": "fallthrough",
                        "reply_to_message_id": "u1", "content": "truthy non-string wins and rejects"}}, 20)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"session_id": "chat", "message_id": "", "id": "second",
                        "reply_to_message_id": "u1", "content": "falsy skipped"}}, 21)
    s.feed(ev("delta.message_done", "usr", parent="u1", role="user", content="user role"), 22)
    s.feed(ev("delta.message_done", "asst", parent="u1", role="assistant", content="assistant role"), 23)

    s = scenario("parent_keys_priority")
    shared(s)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"session_id": "chat", "message_id": "a", "reply_to_message_id": "u1",
                        "parent_message_id": "foreign", "content": "reply_to wins"}}, 1)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"session_id": "chat", "message_id": "b", "reply_to_message_id": "",
                        "parent_message_id": "u1", "content": "falls through"}}, 2)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"session_id": "chat", "message_id": "c", "reply_to_message_id": "foreign",
                        "parent_message_id": "u1", "content": "foreign wins"}}, 3)

    # --- extra: text handling -------------------------------------------
    s = scenario("display_text_and_transcript_precedence")
    shared(s)
    s.feed(ev("message.assistant", "r1", parent="u1", display_text="D", transcript="T", content="C"), 1)
    s.feed(ev("message.assistant", "r2", parent="u1", transcript="T", content="C"), 2)
    s.feed(ev("message.assistant", "r3", parent="u1", transcript="", content="C"), 3)
    s.feed(ev("message.assistant", "r4", parent="u1", transcript=None, content="C"), 4)
    s.feed(ev("message.assistant", "r5", parent="u1", transcript={"messages": []}, content="C"), 5)
    s.feed(ev("message.assistant", "r6", parent="u1", transcript={"messages": [
        {"id": "r6", "role": "assistant", "content": [{"type": "text", "text": "From transcript"}]}]},
        content="C"), 6)
    s.feed(ev("message.assistant", "r7", parent="u1", display_text=5, content=6), 7)
    s.feed(ev("message.assistant", "r8", parent="u1", content=None), 8)
    s.feed(ev("message.assistant", "r9", parent="u1", display_text=""), 9)
    s.feed(ev("message.assistant", "r10", parent="u1", display_text="x\x1b[0m\x7f", display_text_ready=False), 10)
    s.feed(ev("message.assistant", "r10", parent="u1", display_text_ready=True), 11)
    s.feed(ev("message.assistant", "r11", parent="u1", display_text="v", display_text_ready=None), 12)
    s.feed(ev("message.assistant", "r12", parent="u1", display_text="w", display_text_ready=0), 13)
    s.feed(ev("delta.message_done", "r13", parent="u1", display_text="x", display_text_ready=False), 14)

    s = scenario("text_append_forms")
    shared(s)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="a"), 1)
    s.feed(ev("delta.text_append", "r1", parent="u1", text=""), 2)
    s.feed(ev("delta.text_append", "r1", parent="u1", text=5), 3)
    s.feed(ev("delta.text_append", "r1", parent="u1", text=None), 4)
    s.feed(ev("delta.text_append", "r1", parent="u1", text=["b"]), 5)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="b\x1b"), 6)
    s.feed(ev("delta.message_start", "r1", parent="u1", text="ignored on start"), 7)
    s.feed(ev("message.assistant", "r1", parent="u1", content="Z", display_text_ready=False), 8)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="after unready"), 9)
    s.feed(ev("message.assistant", "r1", parent="u1", display_text="Final"), 10)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="after done"), 11)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="Again"), 12)

    s = scenario("streamed_text_kept_apart_from_final_text")
    side_turn(s)
    s.feed(side("delta.message_start", "r1"), 1)
    s.feed(side("delta.text_append", "r1", text="Hel"), 2)
    s.feed(side("delta.text_append", "r1", text="lo"), 3)
    s.feed(side("message.assistant", "r1", display_text="Hello, world.", display_text_ready=False), 4)
    s.feed(side("delta.text_append", "r1", text="!"), 5)
    s.feed(side("delta.message_done", "r1"), 6)
    s.query(6)
    s.query(9.01)

    s = scenario("unicode_text_round_trip")
    shared(s)
    s.feed(ev("delta.text_append", "r1", parent="u1", text="héllo \U0001f600 wörld   "), 1)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="你好 \U0001f389\u0085x"), 2)

    # --- extra: complete / settled thresholds ---------------------------
    s = scenario("complete_and_settled_exact_thresholds")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="A"), 10)
    s.query(12)
    s.query(13)
    s.query(14)
    s.feed(ev("task.status", parent="u1", status="completed"), 20)
    s.query(20)
    s.query(21)
    s.query(22)
    s.query(19)

    s = scenario("settled_without_replies_waits_the_long_quiet")
    shared(s)
    s.feed(ev("task.status", parent="u1", status="completed"), 10)
    s.query(12)
    s.query(13)
    s.query(14)

    s = scenario("follow_up_quiet_exact_threshold")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="A"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.expect_follow_up(3)
    s.ack({"message_id": "u2"}, 10, follow_up=True)
    s.query(39)
    s.query(40)
    s.query(41)

    s = scenario("expect_follow_up_blocks_until_acknowledged")
    shared(s)
    s.feed(ev("delta.message_done", "r1", parent="u1", content="A"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.query(100)
    s.expect_follow_up(101)
    s.query(200)
    s.feed(ev("delta.message_done", "r9", parent="u1", content="held"), 201)
    s.query(300)
    s.ack({"message_id": "u2"}, 301, follow_up=True)
    s.query(301)
    s.query(400)

    s = scenario("abandon_reply_with_task_running")
    side_turn(s)
    s.feed(side("task.status", task_id="t", status="running"), 1)
    s.feed(side("delta.text_append", "r1", text="partial"), 2)
    s.abandon("r1", 3)
    s.query(100)
    s.feed(side("task.status", task_id="t", status="completed"), 101)
    s.query(101)

    s = scenario("reply_not_done_keeps_complete_false_forever")
    shared(s)
    s.feed(ev("delta.message_start", "r1", parent="u1"), 1)
    s.feed(ev("task.status", parent="u1", status="completed"), 2)
    s.query(1000)

    s = scenario("shared_chat_events_with_session_in_other_chat_before_ack_are_held_then_dropped")
    s.new(0, session_id="chat")
    s.feed(ev("delta.message_done", "r1", parent="u1", session="elsewhere", content="No"), 1)
    s.feed({"type": "event", "event": "delta.message_done",
            "payload": {"message_id": "r2", "reply_to_message_id": "u1", "content": "no session"}}, 2)
    s.ack({"message_id": "u1"}, 3)

    s = scenario("no_session_id_turn_accepts_any_chat_until_learned")
    s.new(0, session_id=None)
    s.ack({"message_id": "u1"}, 1)
    s.feed(ev("delta.message_done", "r1", parent="u1", session="whatever", content="Any chat"), 2)
    s.feed(ev("delta.message_done", "r2", parent="u1", session="another", content="Another chat"), 3)

    s = scenario("scope_limit_evicts_oldest", scope={"limit": 2})
    for i, mid in enumerate(["m1", "m2", "m3", "m2", "m4"]):
        s.scope_retire_request({"result": {"message_id": mid}}, i)
    side_turn(s, t=10, user_id="u1", scope=True)
    for i, mid in enumerate(["m1", "m2", "m3", "m4", "m5"]):
        s.feed(side("delta.message_done", mid, content=mid), 11 + i)

    s = scenario("scope_retire_request_forms", scope={})
    s.scope_retire_request({"message_id": "a"}, 0)
    s.scope_retire_request({"result": {"message_id": "b"}}, 0)
    s.scope_retire_request({"result": {"message_id": "c", "reply_to_message_id": "d"}}, 0)
    s.scope_retire_request({"result": {}}, 0)
    s.scope_retire_request({"result": 3}, 0)
    s.scope_retire_request({"result": {"message_id": "x" * 600}}, 0)

    s = scenario("scope_observe_idle_conditions", scope={})
    s.scope_observe_idle(side("agent.status", "i1", activity_code="working"), "side", 0)
    s.scope_observe_idle(side("task.status", "i2", task_id="tk", status="running"), "side", 0)
    s.scope_observe_idle(side("delta.message_start", "i3", parent="pp"), "side", 0)
    s.scope_observe_idle(side("delta.message_done", "i4", content="x"), "side", 0)
    s.scope_observe_idle(side("delta.text_append", "i5", text="x"), "side", 0)
    s.scope_observe_idle(side("message.assistant", "i6", content="x"), "side", 0)
    s.scope_observe_idle(side("message.user", "i7", content="x"), "side", 0)   # not tracked
    s.scope_observe_idle(ev("delta.message_done", "i8", content="x"), "side", 0)  # other chat
    s.scope_observe_idle(side("delta.message_done", "i9", content="x"), None, 0)  # no session
    s.scope_observe_idle(side("delta.message_done", "i10", content="x"), "", 0)
    s.scope_observe_idle({"type": "ack", "event": "delta.message_done",
                          "payload": {"session_id": "side", "message_id": "i11"}}, "side", 0)
    s.scope_observe_idle({"type": "event", "event": "delta.message_done", "session_id": "side",
                          "payload": {"message_id": "i12"}}, "side", 0)
    s.scope_observe_idle({"type": "event", "event": "delta.message_done", "payload": None}, "side", 0)
    s.scope_observe_idle(side("delta.message_done", "x" * 513), "side", 0)

    s = scenario("scope_shared_by_two_open_turns_sees_each_others_retirements", scope={})
    side_turn(s, turn="a", scope=True)
    side_turn(s, t=1, turn="b", user_id="u2", scope=True)
    s.feed(side("delta.message_done", "ra", content="A"), 2, turn="a")
    s.feed(side("delta.message_done", "rb", content="B"), 3, turn="b")
    s.retire(4, turn="a")
    s.feed(side("delta.message_done", "ra", content="A again"), 5, turn="b")
    s.feed(side("delta.message_done", "rb", content="B again"), 6, turn="b")
    s.retire(7, turn="b")

    s = scenario("retire_without_scope_or_on_shared_chat_is_a_noop", scope={})
    shared(s, turn="shared")
    s.feed(ev("delta.message_done", "r1", parent="u1", content="x"), 1, turn="shared")
    s.retire(2, turn="shared")
    s.new(3, turn="own", session_id="side", owns_chat=True)
    s.ack(side_ack("u1"), 3, turn="own")
    s.feed(side("delta.message_done", "r1", content="x"), 4, turn="own")
    s.retire(5, turn="own")

    s = scenario("retire_includes_pending_events_never_acknowledged", scope={})
    s.new(0, turn="one", session_id="side", owns_chat=True, scope=True)
    s.feed(side("delta.message_done", "held1", parent="uX", content="x"), 1, turn="one")
    s.feed(side("task.status", task_id="heldtask", status="running"), 2, turn="one")
    s.retire(3, turn="one")
    side_turn(s, t=4, turn="two", user_id="u2", scope=True)
    s.feed(side("delta.message_done", "held1", content="replay"), 5, turn="two")
    s.feed(side("task.status", task_id="heldtask", status="completed"), 6, turn="two")
    s.feed(side("delta.message_done", "fresh", parent="uX", content="old parent"), 7, turn="two")
    s.feed(side("delta.message_done", "fresh2", content="ok"), 8, turn="two")

    s = scenario("scope_parent_check_only_after_acknowledgement", scope={})
    side_turn(s, turn="one", scope=True)
    s.feed(side("delta.message_done", "a1", content="x"), 1, turn="one")
    s.retire(2, turn="one")
    s.new(3, turn="two", session_id="side", owns_chat=True, scope=True)
    s.feed(side("delta.message_done", "b1", parent="u1", content="held, old parent"), 4, turn="two")
    s.ack(side_ack("u2"), 5, turn="two")
    s.feed(side("delta.message_done", "b2", parent="u1", content="live, old parent"), 6, turn="two")
    s.feed(side("delta.message_done", "b3", parent="u2", content="ok"), 7, turn="two")
    # u1 appears as parent next to u2: still an unauthorised retired parent.
    s.feed(side("delta.message_done", "b4", parent="u2", reply_to_message_id="u2", content="ok too"), 8, turn="two")

    s = scenario("ack_ids_from_reply_to_message_id")
    shared(s)
    s.ack({"result": {"reply_to_message_id": "u5", "session_id": "chat"}}, 1, follow_up=True)
    s.feed(ev("delta.message_done", "r1", parent="u5", content="x"), 2)

    s = scenario("agent_status_activity_text_forms")
    side_turn(s)
    s.feed(side("agent.status", activity_code="working", activity_text=None), 1)
    s.feed(side("agent.status", activity_code="working"), 2)
    s.feed(side("agent.status", activity_code=None, activity_text="only text"), 3)
    s.feed(side("agent.status", activity_text="\x1b[31mred\x1b[0m"), 4)
    s.feed(side("agent.status", activity_code=5, activity_text=["a"]), 5)
    s.feed(side("agent.status", status="running", activity_text="from status"), 6)

    s = scenario("non_dict_inputs_are_ignored")
    shared(s)
    for raw in [{"type": "event", "event": 5, "payload": {"session_id": "chat"}},
                {"type": "event", "payload": {"session_id": "chat"}},
                {"type": ["event"], "event": "agent.status", "payload": {"session_id": "chat"}},
                {"type": "event", "event": "agent.status", "payload": {}}]:
        s.feed(raw, 1)

    # --- reader scenarios -------------------------------------------------
    build_reader_scenarios()


# --------------------------------------------------------------------------
# Reader scenarios: the SDK's tests/test_send_and_wait.py cases at the
# _ReplyReader level (no sockets), plus extras.
# --------------------------------------------------------------------------

def mev(name, message_id=None, *, parent=None, session="main", **payload):
    return ev(name, message_id, parent=parent, session=session,
              parent_key="parent_message_id", **payload)


NOTE = {"type": "event", "event": "message.user",
        "payload": {"session_id": "main", "message_id": "u1", "role": "user", "text": "what is 2 + 2?"}}
ANSWER = [
    NOTE,
    mev("agent.status", activity_code="thinking"),
    mev("delta.message_start", "r1"),
    mev("delta.text_append", "r1", parent="r1", text="Four"),
    mev("delta.text_append", "r1", parent="r1", text="."),
    mev("delta.message_done", "r1", display_text="Four."),
    mev("task.status", status="completed"),
    mev("agent.status", activity_code="idle"),
]
ACK = {"message_id": "u1", "session_id": "main"}


def with_seq(event, seq):
    return dict(event, seq=seq)


def reader_scenario(name, events, *, ack_at=0, ack=ACK, fresh=False, final_t=None):
    """Feed ``events`` (1 s apart), acknowledging before event index ``ack_at``."""
    s = scenario(name, kind="reader")
    s.reader(0)
    t = 1.0
    for i, event in enumerate(events):
        if i == ack_at:
            s.rack(ack, fresh, t)
            t += 1
        s.take(event, t)
        t += 1
    if ack_at >= len(events):
        s.rack(ack, fresh, t)
        t += 1
    s.take({"type": "event", "event": "noop", "payload": {}}, final_t if final_t else t + 10)
    return s


def build_reader_scenarios():
    for k in (0, 3, 99):
        reader_scenario(f"reader_answer_on_the_main_chat_ack_at_{k}", ANSWER, ack_at=k)

    reader_scenario("reader_reply_to_another_message_is_not_the_answer", [
        NOTE,
        mev("delta.message_start", "other", parent="someone-else"),
        mev("delta.text_append", "other", parent="other", text="Not yours"),
        mev("delta.message_done", "other", display_text="Not yours"),
        mev("message.assistant", "elsewhere", session="side", display_text="Wrong chat"),
        *ANSWER[1:],
    ])
    reader_scenario("reader_earlier_answer_still_arriving_is_not_this_one", [
        mev("message.assistant", "old", display_text="Yesterday's answer"),
        mev("task.status", status="completed"),
        *ANSWER,
    ])
    reader_scenario("reader_reply_naming_the_message_counts_wherever_it_falls", [
        mev("message.assistant", "r1", parent="u1", display_text="Named."),
        mev("task.status", status="completed"),
    ])
    reader_scenario("reader_reply_chained_to_a_named_reply_counts_too", [
        mev("message.assistant", "r1", parent="u1", display_text="Let me check."),
        mev("message.assistant", "r2", parent="r1", display_text="It is four."),
        mev("task.status", parent="u1", status="completed"),
    ])
    reader_scenario("reader_message_in_another_chat_does_not_end_the_answer", [
        NOTE,
        {"type": "event", "event": "message.user",
         "payload": {"session_id": "side", "message_id": "s1", "role": "user"}},
        *ANSWER[1:],
    ])
    for k in (0, 5):
        reader_scenario(f"reader_message_from_elsewhere_ends_answer_not_reply_under_way_{k}", [
            NOTE,
            mev("delta.message_start", "r1"),
            mev("delta.text_append", "r1", parent="r1", text="Fo"),
            {"type": "event", "event": "message.user",
             "payload": {"session_id": "main", "message_id": "app-1", "role": "user"}},
            mev("delta.message_start", "app-answer"),
            mev("delta.message_done", "app-answer", display_text="For the app"),
            mev("delta.text_append", "r1", parent="r1", text="ur."),
            mev("delta.message_done", "r1", display_text="Four."),
        ], ack_at=k)
    reader_scenario("reader_blank_reply_waits_for_late_text", [
        NOTE,
        mev("delta.message_start", "r1"),
        mev("delta.message_done", "r1", display_text=""),
        mev("task.status", status="completed"),
        mev("message.assistant", "r1", display_text="Late text."),
    ], final_t=40)

    rows = [with_seq(item, n) for n, item in enumerate([
        NOTE,
        mev("delta.message_start", "r1"),
        mev("delta.text_append", "r1", parent="r1", text="Four"),
        mev("delta.text_append", "r1", parent="r1", text="."),
        mev("delta.message_done", "r1"),
        mev("task.status", status="completed"),
    ], 1)]
    reader_scenario("reader_repeated_seq_is_dropped", rows[:3] + rows[2:3] + rows[3:])

    reader_scenario("reader_new_side_chat_created_by_the_message", [
        {**item, "payload": {**item["payload"], "session_id": "new-chat"}}
        for item in ANSWER[2:]
    ], ack={"message_id": "u1", "session_id": "new-chat", "is_thread": True}, fresh=True, ack_at=99)
    reader_scenario("reader_new_side_chat_fresh_acknowledged_first", [
        {**item, "payload": {**item["payload"], "session_id": "new-chat"}}
        for item in ANSWER[2:]
    ], ack={"message_id": "u1", "session_id": "new-chat", "is_thread": True}, fresh=True, ack_at=0)

    for ack_first in (False, True):
        reader_scenario(f"reader_user_seq_below_live_seq_opens_the_answer_ack_first_{ack_first}", [
            with_seq(mev("task.status", status="running"), 100),
            with_seq(NOTE, 90),
            with_seq(mev("delta.message_start", "r1"), 101),
            with_seq(mev("delta.text_append", "r1", parent="r1", text="Four."), 102),
            with_seq(mev("delta.text_append", "r1", parent="r1", text="Four."), 102),
            with_seq(mev("delta.message_done", "r1"), 103),
        ], ack_at=0 if ack_first else 99)

    own_note = with_seq(NOTE, 90)
    reader_scenario("reader_replayed_user_event_does_not_reopen_closed_answer", [
        own_note,
        with_seq(mev("agent.status", activity_code="thinking"), 100),
        with_seq(mev("message.user", "app-1", role="user"), 91),
        own_note,
        with_seq(mev("message.assistant", "app-answer", display_text="For the app"), 101),
    ])

    rows = [mev("task.status", status="completed"), *ANSWER]
    seqs = [100, 90, *range(101, 101 + len(ANSWER) - 1)]
    reader_scenario("reader_existing_side_chat_lower_seq_user_event", [
        {**row, "seq": seq, "payload": {**row["payload"], "session_id": "side"}}
        for row, seq in zip(rows, seqs)
    ], ack={"message_id": "u1", "session_id": "side", "is_thread": True}, ack_at=99)

    earlier = mev("message.user", "u0", role="user", text="hi")
    rows = [with_seq(earlier, 975), with_seq(NOTE, 976), with_seq(ANSWER[1], 1146),
            with_seq(earlier, 975)]
    rows += [with_seq(item, n) for n, item in enumerate(ANSWER[2:], 1147)]
    reader_scenario("reader_earlier_message_event_repeated_mid_answer", rows, ack_at=99)

    reader_scenario("reader_answer_row_below_live_seq_is_the_reply", [
        with_seq(mev("task.status", status="running"), 1145),
        with_seq(NOTE, 976),
        with_seq(mev("message.assistant", "r1", parent="u1", display_text="Four."), 977),
        with_seq(mev("task.status", status="completed"), 1146),
    ], ack_at=99)

    reader_scenario("reader_several_messages_joined_and_controls_removed", [
        NOTE,
        mev("delta.message_start", "r1"),
        mev("delta.message_done", "r1", display_text="Let me check.\x1b[2J"),
        mev("delta.message_start", "r2", parent="r1"),
        mev("delta.message_done", "r2", parent="r1", display_text="It is 4.\n"),
        mev("task.status", status="completed"),
    ])
    reader_scenario("reader_unfinished_message_is_not_an_answer_yet", [
        NOTE,
        mev("agent.status", activity_code="working"),
        mev("message.assistant", "r1", display_text="", display_text_ready=False),
        mev("message.assistant", "r1", display_text="Done.", display_text_ready=True),
        mev("task.status", status="completed"),
    ])
    reader_scenario("reader_no_answer_yet", [NOTE, mev("agent.status", activity_code="working")])
    reader_scenario("reader_task_finished_without_text_is_empty_answer", [
        NOTE, mev("task.status", status="completed")], final_t=30)
    reader_scenario("reader_whitespace_only_replies_are_skipped_in_text", [
        NOTE,
        mev("delta.message_done", "r1", display_text="  \n "),
        mev("delta.message_done", "r2", parent="r1", display_text="  padded  "),
        mev("delta.message_done", "r3", parent="r2", display_text="Next"),
    ])

    # Sequence handling.
    reader_scenario("reader_seq_forms_that_are_not_deduplicated", [
        NOTE,
        dict(mev("delta.message_start", "r1"), seq=True),
        dict(mev("delta.text_append", "r1", parent="r1", text="a"), seq=True),
        dict(mev("delta.text_append", "r1", parent="r1", text="b"), seq=1.5),
        dict(mev("delta.text_append", "r1", parent="r1", text="c"), seq=1.5),
        dict(mev("delta.text_append", "r1", parent="r1", text="d"), seq="7"),
        dict(mev("delta.text_append", "r1", parent="r1", text="e"), seq="7"),
        dict(mev("delta.text_append", "r1", parent="r1", text="f"), seq=None),
    ])
    reader_scenario("reader_seq_zero_negative_and_equal_are_dropped", [
        NOTE,
        with_seq(mev("delta.text_append", "r1", parent="u1", text="a"), 0),
        with_seq(mev("delta.text_append", "r1", parent="u1", text="b"), -4),
        with_seq(mev("delta.text_append", "r1", parent="u1", text="c"), 1),
        with_seq(mev("delta.text_append", "r1", parent="u1", text="d"), 1),
        with_seq(mev("delta.text_append", "r1", parent="u1", text="e"), 2),
        with_seq(mev("delta.text_append", "r1", parent="u1", text="f"), 1),
        with_seq(mev("message.assistant", "r1", parent="u1", content="G", display_text_ready=False), 1),
        with_seq(mev("message.assistant", "r1", parent="u1", content="H", display_text_ready=False), 2),
        with_seq(mev("delta.text_append", "r1", parent="u1", text="i"), 3),
    ])
    reader_scenario("reader_large_seq_values", [
        NOTE,
        mev("delta.message_start", "r1"),
        with_seq(mev("delta.text_append", "r1", parent="r1", text="a"), 2 ** 40),
        with_seq(mev("delta.text_append", "r1", parent="r1", text="b"), 2 ** 63),
        with_seq(mev("delta.text_append", "r1", parent="r1", text="c"), 2 ** 63),
        with_seq(mev("delta.text_append", "r1", parent="r1", text="d"), 2 ** 63 + 1),
        with_seq(mev("delta.text_append", "r1", parent="r1", text="e"), 2 ** 64 - 1),
        with_seq(mev("delta.text_append", "r1", parent="r1", text="f"), 5),
    ])

    # Events of other chats and malformed events.
    reader_scenario("reader_other_chats_and_malformed_events_are_ignored", [
        NOTE,
        {"type": "ack", "payload": {"session_id": "main"}},
        {"type": "event", "event": "message.user", "payload": None},
        {"type": "event", "event": "delta.message_done", "payload": "x"},
        mev("delta.message_done", "r9", parent="u1", session="another", display_text="Elsewhere"),
        {"type": "event", "event": "delta.message_done", "session_id": "another",
         "payload": {"message_id": "r8", "parent_message_id": "u1", "display_text": "Elsewhere 2"}},
        {"type": "event", "event": "delta.message_done", "session_id": "main",
         "payload": {"message_id": "r1", "parent_message_id": "u1", "display_text": "Top-level session"}},
        {"type": "event", "event": "delta.message_done",
         "payload": {"message_id": "r2", "parent_message_id": "u1", "display_text": "No session"}},
        {"type": "event", "event": "delta.message_done", "message_id": "r3",
         "payload": {"session_id": "main", "parent_message_id": "u1", "display_text": "Top-level id"}},
        {"type": "event", "event": "delta.message_done",
         "payload": {"session_id": "main", "id": "r4", "parent_message_id": "u1", "display_text": "id key"}},
        {"type": "event", "event": "message.user", "payload": {"session_id": "main", "message_id": 5}},
        mev("delta.message_done", "r5", display_text="after bad user row"),
    ])

    reader_scenario("reader_message_user_with_unknown_id_closes_and_known_id_opens", [
        NOTE,
        mev("delta.message_done", "r1", display_text="open"),
        {"type": "event", "event": "message.user", "payload": {"session_id": "main", "message_id": "x"}},
        mev("delta.message_done", "r2", display_text="closed"),
        {"type": "event", "event": "message.user", "payload": {"session_id": "main"}},
        mev("delta.message_done", "r3", display_text="closed still"),
        {"type": "event", "event": "message.user", "message_id": "u1", "payload": {"session_id": "main"}},
        mev("delta.message_done", "r4", display_text="reopened by top-level id"),
        {"type": "event", "event": "message.user", "payload": {"session_id": "main", "id": "u1"}},
        mev("delta.message_done", "r5", display_text="reopened by id key"),
    ])

    reader_scenario("reader_acknowledged_with_reply_to_message_id_ids", [
        {"type": "event", "event": "message.user", "payload": {"session_id": "main", "message_id": "u7"}},
        mev("delta.message_done", "r1", display_text="by reply_to id"),
        mev("delta.message_done", "r2", parent="u1", display_text="by message id"),
    ], ack={"message_id": "u1", "reply_to_message_id": "u7", "session_id": "main"})

    reader_scenario("reader_task_follows_reply_and_status_after_answer", [
        NOTE,
        mev("delta.message_done", "r1", display_text="Done."),
        mev("agent.status", activity_code="working"),
        mev("agent.status", activity_code="idle"),
        mev("task.status", status="completed"),
    ])

    # Held-event bounds and acknowledgement errors.
    reader_scenario("reader_held_events_are_bounded",
                    [mev("agent.status", activity_code="thinking") for _ in range(65)] + [NOTE], ack_at=99)
    reader_scenario("reader_held_events_exactly_at_the_bound",
                    [mev("agent.status", activity_code="thinking") for _ in range(64)] + [NOTE], ack_at=99)
    reader_scenario("reader_held_text_is_bounded", [
        mev("delta.text_append", "r1", parent="u1", text=R("é", 20000)),
        mev("delta.text_append", "r1", parent="u1", text=R("é", 20000)),
        mev("delta.text_append", "r1", parent="u1", text="a"),
    ], ack_at=99)
    reader_scenario("reader_held_text_counts_every_text_field", [
        mev("message.assistant", "r1", parent="u1", text=R("a", 16000), display_text=R("b", 16000),
            content=R("c", 16000), transcript=R("d", 16000)),
        mev("message.assistant", "r1", parent="u1", text=5, display_text=None, content="e" * 10),
        mev("message.assistant", "r1", parent="u1", transcript={"messages": []}, content="f" * 10),
    ], ack_at=99)
    reader_scenario("reader_held_text_budget_is_not_reset_by_acknowledgement", [
        mev("delta.text_append", "r1", parent="u1", text=R("a", 40000)),
        NOTE,
    ], ack_at=2)
    s = scenario("reader_held_text_budget_after_ack_does_not_apply", kind="reader")
    s.reader(0)
    s.take(mev("delta.text_append", "r1", parent="u1", text=R("a", 40000)), 1)
    s.rack(ACK, False, 2)
    s.take(mev("delta.text_append", "r1", parent="u1", text=R("b", 40000)), 3)
    s.take(mev("delta.text_append", "r1", parent="u1", text=R("c", 40000)), 4)

    for k, bad in enumerate([{"message_id": ""}, {"result": 3}, {"result": {}}]):
        s = scenario(f"reader_unusable_acknowledgement_{k}", kind="reader")
        s.reader(0)
        s.take(mev("delta.message_done", "r1", parent="u1", display_text="held"), 1)
        s.rack(bad, False, 2)
        s.take(mev("delta.message_done", "r2", parent="u1", display_text="after"), 3)
        s.rack(ACK, False, 4)
        s.take(mev("delta.message_done", "r3", parent="u1", display_text="after good ack"), 5)

    s = scenario("reader_turn_error_during_routing", kind="reader")
    s.reader(0)
    s.rack(ACK, False, 1)
    s.take(mev("delta.text_append", "r1", parent="u1", text=R("é", 33000)), 2)
    s.take(mev("delta.text_append", "r1", parent="u1", text="ok"), 3)

    s = scenario("reader_turn_error_while_replaying_held_events", kind="reader")
    s.reader(0)
    s.take(mev("delta.text_append", "r1", parent="u1", text=R("é", 33000)), 1)
    s.take(mev("delta.message_done", "r2", parent="u1", display_text="second held"), 2)
    s.rack(ACK, False, 3)
    s.take(mev("delta.message_done", "r3", parent="u1", display_text="live"), 4)

    s = scenario("reader_side_chat_acknowledgement_requires_thread", kind="reader")
    s.reader(0, session_id="side")
    s.take(side("delta.message_done", "r1", parent="u1", display_text="held"), 1)
    s.rack({"message_id": "u1", "session_id": "side"}, False, 2)
    s.rack({"message_id": "u1", "session_id": "side", "is_thread": True}, True, 3)
    s.take(side("delta.message_done", "r2", display_text="after fresh ack"), 4)

    s = scenario("reader_unknown_session_learned_from_acknowledgement", kind="reader")
    s.reader(0, session_id=None)
    s.rack({"message_id": "u1", "session_id": "learned"}, False, 1)
    s.take(ev("delta.message_done", "r1", parent="u1", session="learned", display_text="Yes"), 2)
    s.take(ev("delta.message_done", "r2", parent="u1", session="other", display_text="No"), 3)


# --------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------

def load_sdk(sdk: Path):
    src = sdk / "linux" / "src" / "musegadget"

    fake_time = types.SimpleNamespace(now=BASE)
    fake_time.monotonic = lambda: fake_time.now

    spec = importlib.util.spec_from_file_location("musegadget_muse_turn", src / "muse_turn.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["musegadget_muse_turn"] = module
    spec.loader.exec_module(module)
    module.time = fake_time

    tree = ast.parse((src / "service.py").read_text())
    wanted_names = {"MAX_HELD_EVENTS", "MAX_HELD_TEXT_BYTES", "_text_bytes", "_reply_text", "_ReplyReader"}
    body = []
    for node in tree.body:
        name = None
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            name = node.name
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
        if name in wanted_names:
            body.append(node)
            wanted_names.discard(name)
    assert not wanted_names, f"missing in service.py: {wanted_names}"
    import __future__
    code = compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])),
                   "service.py:_ReplyReader", "exec",
                   flags=__future__.annotations.compiler_flag, dont_inherit=True)
    namespace = {"asyncio": asyncio, "MuseTurn": module.MuseTurn,
                 "_acknowledged_message_ids": module._acknowledged_message_ids}
    exec(code, namespace)
    return module, fake_time, namespace


def jsonable_reply(r):
    return {"message_id": r.message_id, "text": long_text(r.text), "streamed": long_text(r.streamed),
            "done": r.done, "bound": r.bound}


def jsonable_event(m, e):
    if isinstance(e, m.AgentStatus):
        return {"type": "agent_status", "activity_code": e.activity_code,
                "activity_text": e.activity_text}
    if isinstance(e, m.Reply):
        return {"type": "reply", **jsonable_reply(e)}
    if isinstance(e, m.TaskFinished):
        return {"type": "task_finished"}
    raise AssertionError(e)


def turn_state(m, turn, now):
    return {
        "acknowledged": turn.acknowledged,
        "busy": turn.busy,
        "task_finished": turn.task_finished,
        "activity_code": turn.activity_code,
        "session_id": turn.session_id,
        "complete": turn.complete(now),
        "settled": turn.settled(now),
        "last_activity": round(turn.last_activity - BASE, 6),
        "replies": [jsonable_reply(r) for r in turn.replies.values()],
    }


def scope_state(scope):
    return sorted([list(i) for i in scope.ids])


def error_record(exc):
    return {"kind": type(exc).__name__, "message": str(exc)}


def run_scenario(m, clock, ns, sc):
    out = {**sc, "steps": []}
    scope = None
    if sc["scope"] is not None:
        scope = m.ReplayScope(**sc["scope"])
    turns: dict = {}
    reader = None

    for step in sc["steps"]:
        now = BASE + step["t"]
        clock.now = now
        res = {}
        op = step["op"]
        name = step.get("turn", "main")
        step_in = expand(step)
        try:
            if op == "new_turn":
                until = step_in["ignore_parentless_until"]
                turns[name] = m.MuseTurn(
                    step_in["session_id"], owns_chat=step_in["owns_chat"],
                    replay_scope=scope if step_in["scope"] else None,
                    ignore_parentless_until=0.0 if until is None else BASE + until)
            elif op == "feed":
                res["events"] = [jsonable_event(m, e) for e in turns[name].feed(step_in["event"])]
            elif op == "acknowledge":
                res["events"] = [jsonable_event(m, e) for e in
                                 turns[name].acknowledge(step_in["response"], follow_up=step_in["follow_up"])]
            elif op == "expect_follow_up":
                turns[name].expect_follow_up()
            elif op == "abandon_reply":
                turns[name].abandon_reply(step_in["message_id"])
            elif op == "retire":
                turns[name].retire()
            elif op == "query":
                pass
            elif op == "scope_retire_request":
                scope.retire_request(step_in["response"])
            elif op == "scope_observe_idle":
                scope.observe_idle(step_in["event"], step_in["session_id"])
            elif op == "event_ids":
                ids = m.ReplayScope.event_ids(step_in["event"], include_parents=step_in["include_parents"])
                res["result"] = sorted([list(i) for i in ids])
            elif op == "transcript_text":
                res["result"] = m.transcript_text(step_in["value"], step_in["message_id"])
            elif op == "new_reader":
                reader = ns["_ReplyReader"](m.MuseTurn(step_in["session_id"]))
            elif op == "take":
                reader.changed.clear()
                reader.take(step_in["event"])
                res["changed"] = reader.changed.is_set()
            elif op == "reader_acknowledge":
                reader.changed.clear()
                reader.acknowledge(step_in["response"], fresh=step_in["fresh"])
                res["changed"] = reader.changed.is_set()
            else:
                raise AssertionError(op)
        except (ValueError, KeyError) as exc:
            res["error"] = error_record(exc)
            if op in ("take", "reader_acknowledge"):
                res["changed"] = reader.changed.is_set()

        state = {}
        if sc["kind"] == "turn":
            if op not in ("event_ids", "transcript_text", "scope_retire_request",
                          "scope_observe_idle") and name in turns:
                state = turn_state(m, turns[name], now)
            if scope is not None:
                state["scope_ids"] = scope_state(scope)
        else:
            state = turn_state(m, reader.turn, now)
            state["after_note"] = reader.after_note
            state["held"] = len(reader.held)
            state["reader_acknowledged"] = reader.user_ids is not None
            state["reply_text"] = long_text(ns["_reply_text"](reader.turn))
        res["state"] = state
        out["steps"].append({**step, "result": res})
    return out


def render(out: dict) -> str:
    """One line per step, so diffs stay readable without indenting 2,500 steps."""
    def dump(value):
        return json.dumps(value, sort_keys=True, ensure_ascii=True)

    head = {k: v for k, v in out.items() if k != "scenarios"}
    parts = []
    for sc in out["scenarios"]:
        meta = {k: v for k, v in sc.items() if k != "steps"}
        steps = ",\n".join(dump(step) for step in sc["steps"])
        parts.append(dump(meta)[:-1] + ',"steps":[\n' + steps + "\n]}")
    return dump(head)[:-1] + ',"scenarios":[\n' + ",\n".join(parts) + "\n]}\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    sdk = Path(args.sdk).resolve()

    head = subprocess.run(
        ["git", "-C", str(sdk), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    if head != PINNED_COMMIT:
        print(f"refusing: SDK is at {head}, expected {PINNED_COMMIT}", file=sys.stderr)
        return 1

    sys.dont_write_bytecode = True
    m, clock, ns = load_sdk(sdk)

    build_turn_scenarios()
    names = [s.data["name"] for s in SCENARIOS]
    assert len(names) == len(set(names)), "duplicate scenario names"
    scenarios = [run_scenario(m, clock, ns, s.data) for s in SCENARIOS]

    out = {
        "sdk_commit": PINNED_COMMIT,
        "description": "Golden behaviour vectors for muse_turn.MuseTurn, ReplayScope, "
                       "transcript_text and service._ReplyReader, run on a fake clock.",
        "constants": {
            "reply_quiet_s": m.REPLY_QUIET_S,
            "detail_reply_quiet_s": m.DETAIL_REPLY_QUIET_S,
            "empty_reply_grace_s": m.EMPTY_REPLY_GRACE_S,
        },
        "scenarios": scenarios,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(render(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())

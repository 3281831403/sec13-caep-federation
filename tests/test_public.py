"""Public smoke tests for CAEP shared signal ingestion."""

from __future__ import annotations

import pytest

from caepfed import (
    STAGES,
    apply_events,
    check_subject,
    check_transmitter,
    event_key,
    ingest,
    order_events,
    parse_set,
)

DOC = (
    "iss=https://transmitter.example.org\n"
    "aud=https://receiver.example.org\n"
    "jti=set-0a1b2c\n"
    "iat=2026-12-01T00:00:00Z\n"
    "sub=user@example.org\n"
    "event=session-revoked\n"
    "reason=admin-action\n"
)
TRANSMITTERS = ("https://transmitter.example.org", "https://partner.example.org")
STATE = {
    "subjects": ("user@example.org",),
    "status": {"user@example.org": "enabled"},
    "watermark": "2026-11-30T00:00:00Z",
}
NOW = "2026-12-01T00:05:00Z"


def _event(**over):
    fields = {
        "iss": "https://transmitter.example.org",
        "aud": "https://receiver.example.org",
        "jti": "set-0a1b2c",
        "iat": "2026-12-01T00:00:00Z",
        "sub": "user@example.org",
        "event": "session-revoked",
        "reason": "admin-action",
    }
    fields.update(over)
    return "".join("%s=%s\n" % (key, fields[key]) for key in (
        "iss", "aud", "jti", "iat", "sub", "event", "reason"))


def test_event_shape_and_transmitter_anchor() -> None:
    event = parse_set(DOC)
    assert event["jti"] == "set-0a1b2c"
    assert event["event"] == "session-revoked"
    assert check_transmitter(event, TRANSMITTERS)["state"] == "ok"
    lookalike = parse_set(_event(iss="https://transmitter.example.org.evil"))
    assert check_transmitter(lookalike, TRANSMITTERS)["reason"] == "unknown_transmitter"
    with pytest.raises(ValueError):
        parse_set(_event(jti="set-0A1B2C"))
    with pytest.raises(ValueError):
        parse_set(_event(event="session-paused"))
    with pytest.raises(ValueError):
        parse_set(_event(reason="guess"))
    with pytest.raises(ValueError):
        parse_set(_event() + "extra=1\n")
    with pytest.raises(ValueError):
        parse_set(_event(iat="2026-12-01 00:00:00Z"))


def test_audience_and_subject_tracking() -> None:
    event = parse_set(DOC)
    shifted = parse_set(_event(aud="https://Receiver.example.org"))
    assert check_transmitter(shifted, TRANSMITTERS)["reason"] == "wrong_receiver"
    other = parse_set(_event(aud="https://receiver.example.org.evil"))
    assert check_transmitter(other, TRANSMITTERS)["reason"] == "wrong_receiver"
    assert check_subject(event, STATE["subjects"])["state"] == "ok"
    stranger = parse_set(_event(sub="stranger@example.org"))
    assert check_subject(stranger, STATE["subjects"])["reason"] == "unknown_subject"
    assert check_subject(stranger, ())["reason"] == "unknown_subject"
    with pytest.raises(ValueError):
        parse_set(_event(sub="User@example.org"))


def test_order_window_and_freshness() -> None:
    event = parse_set(DOC)
    assert order_events([event], NOW)["state"] == "ok"
    assert order_events([event], "2026-12-01T00:09:59Z")["state"] == "ok"
    stale = order_events([event], "2026-12-01T00:10:01Z")
    assert stale["state"] == "rejected"
    assert stale["reason"] == "stale_event"
    assert stale["events"] == ()
    future = order_events([event], "2026-11-30T23:58:00Z")
    assert future["reason"] == "future_event"
    assert order_events([event], "not-a-clock")["reason"] == "malformed_clock"


def test_ties_dedup_and_watermark() -> None:
    first = parse_set(_event(jti="set-000002"))
    second = parse_set(_event(jti="set-000001"))
    tie = order_events([first, second], NOW)
    assert [item["jti"] for item in tie["events"]] == ["set-000001", "set-000002"]
    assert event_key(first) != event_key(second)
    assert len(order_events([first, first], NOW)["events"]) == 1
    already = apply_events(
        {"status": {"user@example.org": "enabled"}, "watermark": "2026-12-01T00:00:00Z"},
        (parse_set(DOC),),
    )
    assert already["state"] == "ok"
    assert already["applied"] == ()
    assert already["ignored"] == (event_key(parse_set(DOC)),)
    assert already["watermark"] == "2026-12-01T00:00:00Z"
    fresh = apply_events({"status": {}, "watermark": ""}, (parse_set(DOC),))
    assert fresh["applied"] == (event_key(parse_set(DOC)),)
    assert fresh["status"] == {"user@example.org": "disabled"}
    assert fresh["watermark"] == "2026-12-01T00:00:00Z"


def test_ingest_walk_transitions_and_rollback() -> None:
    accepted = ingest([DOC], TRANSMITTERS, STATE, NOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "stream"
    assert accepted["stages"] == list(STAGES)
    assert accepted["applied"] == (event_key(parse_set(DOC)),)
    assert accepted["status"] == {"user@example.org": "disabled"}
    assert accepted["watermark"] == "2026-12-01T00:00:00Z"
    recovered = ingest([_event(event="session-recovered", jti="set-0a1b2d")],
                       TRANSMITTERS, STATE, NOW)
    assert recovered["status"] == {"user@example.org": "enabled"}
    stranger = ingest([_event(sub="stranger@example.org")], TRANSMITTERS, STATE, NOW)
    assert stranger["stage"] == "subject"
    assert stranger["stages"] == ["parse", "transmitter", "subject"]
    assert stranger["reason"] == "unknown_subject"
    assert stranger["applied"] == ()
    assert stranger["status"] == {}
    assert stranger["watermark"] == ""
    assert STATE == {
        "subjects": ("user@example.org",),
        "status": {"user@example.org": "enabled"},
        "watermark": "2026-11-30T00:00:00Z",
    }
"""CAEP shared signals event ingestion.

A batch of security event tokens arrives from one or more transmitters.  Each
token names its issuer, the receiver audience, an identifier, an issue instant,
a subject, an event type and a reason.  The receiver accepts only known
transmitters and its own audience, only subjects it already tracks, and only
events up to a freshness bound in the past.  Events are deduplicated by issuer
and identifier, ordered by issue instant and identifier, and applied against a
watermark: an event at or below the watermark is ignored so replaying a batch is
idempotent.  Applying an event moves the subject status through a fixed
transition table.  Ingestion walks parse, transmitter, subject, order and
stream; a refusal leaves the caller state untouched.
"""

from __future__ import annotations

import datetime
import re

ERROR = "invalid security event"
STAGES = ("parse", "transmitter", "subject", "order", "stream")
EVENTS = ("session-revoked", "session-recovered", "credential-change")
REASONS = ("admin-action", "user-action", "policy", "risk")
TRANSITIONS = {
    "session-revoked": "disabled",
    "session-recovered": "enabled",
    "credential-change": "pending",
}
RECEIVER = "https://receiver.example.org"
FRESH = 600
SKEW = 60
MAX_BATCH = 5
JTI_PATTERN = re.compile(r"set-[0-9a-f]{6,12}")
SUBJECT_PATTERN = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}@[a-z0-9][a-z0-9-]{0,62}\.[a-z]{2,24}")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
FIELDS = ("iss", "aud", "jti", "iat", "sub", "event", "reason")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _utc(value):
    text = _text(value, 32)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc


def _https(value):
    text = _text(value, 200)
    if not text.startswith("https://") or len(text) < 12:
        raise ValueError(ERROR)
    if any(ch in text for ch in "?#,| "):
        raise ValueError(ERROR)
    return text


def parse_set(text):
    """Read one security event token."""
    lines = _text(text, 4000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    fields = {}
    for line in lines:
        if not line or line != line.strip() or "=" not in line:
            raise ValueError(ERROR)
        key, _, value = line.partition("=")
        if key not in FIELDS or key in fields:
            raise ValueError(ERROR)
        fields[key] = value
    if set(fields) != set(FIELDS):
        raise ValueError(ERROR)
    if not JTI_PATTERN.fullmatch(fields["jti"]):
        raise ValueError(ERROR)
    if fields["event"] not in EVENTS:
        raise ValueError(ERROR)
    if fields["reason"] not in REASONS:
        raise ValueError(ERROR)
    if not SUBJECT_PATTERN.fullmatch(fields["sub"]):
        raise ValueError(ERROR)
    _utc(fields["iat"])
    return {
        "iss": _https(fields["iss"]),
        "aud": _https(fields["aud"]),
        "jti": fields["jti"],
        "iat": fields["iat"],
        "sub": fields["sub"],
        "event": fields["event"],
        "reason": fields["reason"],
    }


def event_key(set_doc):
    """Identify one event across transmissions: issuer plus identifier."""
    return (set_doc["iss"], set_doc["jti"])


def check_transmitter(set_doc, allowed):
    """Check the issuing transmitter and the receiver audience."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(allowed, (list, tuple)) or not allowed:
        result["reason"] = "malformed_transmitter_set"
        return result
    # The issuer must match a trusted entry verbatim: an extra path suffix
    # or a different port is a different issuer, so prefix matching is wrong.
    if not any(set_doc["iss"] == item for item in allowed):
        result["reason"] = "unknown_transmitter"
        return result
    # The audience must be the receiver's own identifier exactly; a different
    # case denotes a different entity.
    if set_doc["aud"] != RECEIVER:
        result["reason"] = "wrong_receiver"
        return result
    result["state"] = "ok"
    return result


def check_subject(set_doc, subjects):
    """Check that the receiver already tracks this subject."""
    result = {"state": "rejected", "reason": ""}
    if not isinstance(subjects, (list, tuple)):
        result["reason"] = "malformed_subject_set"
        return result
    # Every subject must already be tracked; the size of the tracking set
    # never relaxes the membership check (an empty set rejects everything).
    if set_doc["sub"] not in subjects:
        result["reason"] = "unknown_subject"
        return result
    result["state"] = "ok"
    return result


def order_events(events, now):
    """Deduplicate, order and bound one batch of events."""
    result = {"state": "rejected", "reason": "", "events": ()}
    if not isinstance(events, (list, tuple)) or not events:
        result["reason"] = "malformed_event_list"
        return result
    try:
        moment = _utc(str(now))
    except (TypeError, ValueError):
        result["reason"] = "malformed_clock"
        return result
    seen = set()
    unique = []
    for event in events:
        key = event_key(event)
        if key in seen:
            # Duplicate of an earlier (issuer, jti) entry: keep the first.
            continue
        seen.add(key)
        unique.append(event)
    # Deterministic order: issue instant first, then the identifier's byte
    # order, so equal instants never depend on arrival order.
    ordered = sorted(
        unique,
        key=lambda item: (_utc(item["iat"]), item["jti"].encode("ascii")),
    )
    for event in ordered:
        issued = _utc(event["iat"])
        if moment - issued > datetime.timedelta(seconds=FRESH):
            result["reason"] = "stale_event"
            return result
        if issued - moment > datetime.timedelta(seconds=SKEW):
            result["reason"] = "future_event"
            return result
    result.update(state="ok", events=tuple(ordered))
    return result


def apply_events(state, events):
    """Apply ordered events against the stream watermark."""
    result = {"state": "rejected", "reason": "", "applied": (), "ignored": (),
              "status": {}, "watermark": ""}
    if not isinstance(state, dict):
        result["reason"] = "malformed_state"
        return result
    status = {str(key): str(value) for key, value in (state.get("status") or {}).items()}
    watermark = str(state.get("watermark") or "")
    applied = []
    ignored = []
    for event in events:
        moment = _utc(event["iat"])
        if watermark:
            mark = _utc(watermark)
            # At or below the watermark: replay/old event, ignore without
            # touching account state.
            if moment <= mark:
                ignored.append(event_key(event))
                continue
        status[event["sub"]] = TRANSITIONS[event["event"]]
        applied.append(event_key(event))
        watermark = event["iat"]
    result.update(state="ok", applied=tuple(applied), ignored=tuple(ignored),
                  status=dict(sorted(status.items())), watermark=watermark)
    return result


def _reject(result, stage, reason):
    """Record the refusal at the stage where the pipeline stopped.

    ``stage`` is the rejecting segment itself and ``stages`` is the
    trajectory walked through that segment (inclusive).  All outcome
    payloads are cleared so a refusal reports no applied/ignored events,
    no status and no watermark.
    """
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["applied"] = ()
    result["ignored"] = ()
    result["status"] = {}
    result["watermark"] = ""
    return result


def ingest(texts, allowed, state, now):
    """Walk parse, transmitter, subject, order and stream."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "applied": (),
        "ignored": (),
        "status": {},
        "watermark": "",
    }
    if not isinstance(texts, (list, tuple)) or not 1 <= len(texts) <= MAX_BATCH:
        return _reject(result, "parse", "malformed_batch")
    parsed = []
    for text in texts:
        try:
            parsed.append(parse_set(text))
        except (TypeError, ValueError):
            return _reject(result, "parse", "malformed_event")
    for event in parsed:
        verdict = check_transmitter(event, allowed)
        if verdict["state"] != "ok":
            return _reject(result, "transmitter", verdict["reason"])
    subjects = state.get("subjects") if isinstance(state, dict) else ()
    for event in parsed:
        verdict = check_subject(event, subjects)
        if verdict["state"] != "ok":
            return _reject(result, "subject", verdict["reason"])
    ordered = order_events(parsed, now)
    if ordered["state"] != "ok":
        return _reject(result, "order", ordered["reason"])
    stream = apply_events(state, ordered["events"])
    if stream["state"] != "ok":
        return _reject(result, "stream", stream["reason"])
    result.update(
        state="accepted",
        stage="stream",
        stages=list(STAGES),
        applied=stream["applied"],
        ignored=stream["ignored"],
        status=stream["status"],
        watermark=stream["watermark"],
    )
    return result

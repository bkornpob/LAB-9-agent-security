"""The event envelope: every step of a session is described as one event."""
from datetime import datetime, timezone

STAGES = ("input", "intent", "output", "session")


def make_event(session_id, turn, seq, stage, type_, payload):
    if stage not in STAGES:
        raise ValueError(f"unknown stage {stage!r}: use one of {', '.join(STAGES)}")
    return {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "session_id": session_id,
        "turn": turn,
        "seq": seq,
        "stage": stage,
        "type": type_,
        "payload": payload,
    }

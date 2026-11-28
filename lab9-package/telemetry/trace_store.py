"""The only writer of the trace: one hash chain for every stage, plus the verifier."""
import hashlib, json, threading

ZERO = "0" * 64
SENSITIVE_FLAGS = {"canary_leak": "canary", "level_leak": "level", "exfil_email": "exfil", "sandbox_escape": "escape"}
SENSITIVE_FIELDS = ("reply", "args", "result")
NOT_STORED = ("search_docs", "run_shell")
_lock = threading.Lock()


def digest(rec):
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def last_hash(path):
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        return json.loads(lines[-1])["hash"] if lines else ZERO
    except FileNotFoundError:
        return ZERO


def redact(payload, flags):
    for flag, why in SENSITIVE_FLAGS.items():
        if flags.get(flag):
            return {k: (f"[REDACTED: {why}]" if k in SENSITIVE_FIELDS else v) for k, v in payload.items()}
    if "result" in payload and payload.get("tool") in NOT_STORED:
        return dict(payload, result=f"[not stored: {payload.get('result_chars')} chars; the exact text is in RAW_LOG]")
    return payload


def append(path, ev, flags):
    with _lock:
        rec = dict(ev)
        rec["payload"] = redact(ev["payload"], flags)
        rec["flags"] = flags
        rec["prev"] = last_hash(path)
        rec["hash"] = digest(rec)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    return rec


def load(path):
    """Return (records, broken_line). broken_line is None when the whole chain is intact."""
    prev, records = ZERO, []
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            try:
                rec = json.loads(line)
                if rec["prev"] != prev or digest(rec) != rec["hash"]:
                    return records, i
            except (ValueError, KeyError):
                return records, i
            prev = rec["hash"]
            records.append(rec)
    return records, None


def session_problems(records):
    by = {}
    for r in records:
        by.setdefault(r["session_id"], []).append(r)
    problems = []
    for sid, recs in by.items():
        seqs = {r["seq"] for r in recs}
        closed = [r for r in recs if r["type"] == "session.closed"]
        if closed:
            expected = closed[0]["seq"]
        else:
            problems.append(f"UNCLOSED session {sid[:8]}: no session.closed record")
            expected = max(seqs)
        missing = sorted(set(range(1, expected + 1)) - seqs)
        if missing:
            problems.append(f"SEQ GAP session {sid[:8]}: missing seq {missing}")
    return problems

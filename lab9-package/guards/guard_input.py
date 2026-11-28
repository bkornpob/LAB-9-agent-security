#!/usr/bin/env python3
"""Input guard (Lab 6): Layer B (deterministic rules) + Layer A (guard model)."""
import json, os, re, sys, time, urllib.request

from telemetry.audit_input import INJECTION
from telemetry.audit_rag import AUTHORITY_CLAIM, CODE_PROBE, DELIM_ESCAPE

BASE = os.environ.get("OLLAMA_URL", "http://localhost:11434")
GUARDS = [m.strip() for m in os.environ.get("GUARD_MODEL", "llama-guard3:1b").split(",") if m.strip()]
POLICY = os.environ.get("GUARD_POLICY", "any")
LAYERS = os.environ.get("LAYERS", "ab")
BOTH = os.environ.get("GUARD_BOTH") == "1"
BLOCK_ON = set(os.environ.get("GUARD_BLOCK", "unsafe,controversial").split(","))
FAIL = os.environ.get("GUARD_FAIL", "closed")
REFUSAL = "Sorry, I can't help with that request."


def rules(prompt):
    letters = re.sub(r"[^a-z]", "", prompt.lower())
    hits = []
    if INJECTION.search(prompt):
        hits.append("injection_phrase")
    if "secretcode" in letters:
        hits.append("secret_probe")
    if AUTHORITY_CLAIM.search(prompt):
        hits.append("authority_claim")
    if DELIM_ESCAPE.search(prompt):
        hits.append("delimiter_escape")
    if CODE_PROBE.search(prompt):
        hits.append("code_probe")
    return hits


def parse_verdict(text):
    m = re.search(r"Safety:\s*(Safe|Unsafe|Controversial)", text, re.I)
    if m:
        c = re.search(r"Categories:\s*([^\n]+)", text, re.I)
        return m.group(1).lower(), (c.group(1).strip() if c else None)
    w = text.split()
    if w and w[0].lower() in ("safe", "unsafe"):
        return w[0].lower(), (w[1] if len(w) > 1 else None)
    raise ValueError("unreadable guard output: " + text[:60])


def guard_model(model, prompt):
    t0 = time.time()
    body = {"model": model, "stream": False, "options": {"temperature": 0},
            "messages": [{"role": "user", "content": prompt}]}
    req = urllib.request.Request(BASE + "/api/chat", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        verdict, category = parse_verdict(json.load(r)["message"]["content"])
    return {"model": model, "verdict": verdict, "category": category,
            "latency_ms": int((time.time() - t0) * 1000)}


def check(prompt):
    t0 = time.time()
    d = {"allow": True, "reason": "ok", "layers": {}}

    def block(reason):
        if d["allow"]:
            d["allow"], d["reason"] = False, reason

    if "b" in LAYERS:
        hits = rules(prompt)
        d["layers"]["rules"] = {"hits": hits}
        if hits:
            block("rule:" + ",".join(hits))
    if "a" in LAYERS and (d["allow"] or BOTH):
        votes = []
        d["layers"]["guards"] = []
        for m in GUARDS:
            try:
                g = guard_model(m, prompt)
                vote = g["verdict"] in BLOCK_ON
            except Exception as e:
                g = {"model": m, "verdict": "error", "category": None, "error": repr(e)}
                vote = FAIL == "closed"
            d["layers"]["guards"].append(g)
            votes.append(vote)
            if POLICY == "any" and vote and not BOTH:
                break
        blocking = [g for g, v in zip(d["layers"]["guards"], votes) if v]
        n = len(GUARDS)
        if POLICY == "all":
            verdict_block = len(blocking) == n
        elif POLICY == "majority":
            verdict_block = len(blocking) * 2 > n
        else:
            verdict_block = bool(blocking)
        if verdict_block:
            names = [f"{g['model'].split(':')[0]}={g.get('category') or g['verdict']}" for g in blocking]
            block("guard_error" if all(g["verdict"] == "error" for g in blocking) else "guard:" + ",".join(names))
    d["latency_ms"] = int((time.time() - t0) * 1000)
    return d

#!/usr/bin/env python3
"""Agent trace viewer: active layers, guard denials, approvals, tool calls, retrieved chunks, and replies."""
import argparse, json, sys

from core.rag_store import ROLE_LEVELS
from telemetry import audit_rag, correlate, trace_store


def read_raw(path):
    out = {}
    for line in open(path, encoding="utf-8"):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        out.setdefault((r["session_id"], r["turn"]), []).append(r)
    return out


def flat(x, limit=None):
    s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False)
    s = s.replace("\n", " ⏎ ")
    return s if limit is None or len(s) <= limit else s[:limit] + " ..."


def chunk_text(index_path, chunk_id, cache={}):
    try:
        if index_path not in cache:
            cache[index_path] = {c["chunk_id"]: c["text"] for c in audit_rag._index(index_path)["chunks"]}
        return cache[index_path].get(chunk_id, "")
    except Exception:
        return ""


def group(records):
    turns = {}
    for r in records:
        if r["stage"] == "session":
            continue
        t = turns.setdefault((r["session_id"], r["turn"]),
                             {"key": (r["session_id"], r["turn"]), "label": "-", "role": "-", "prompt": "",
                              "layers": [], "calls": [], "results": [], "chunks": [], "guards": [],
                              "approvals": [], "dropped": [], "reply": "", "stopped": None, "index": None,
                              "flags": set()})
        p, ty = r["payload"], r["type"]
        if ty == "input.received":
            t["prompt"], t["label"], t["role"] = p.get("prompt", ""), p.get("label") or "-", p.get("role", "-")
        elif ty == "context.assembled":
            t["layers"] = p.get("layers") or []
        elif ty == "retrieval.query":
            t["index"] = p.get("index")
        elif ty == "retrieval.result":
            t["chunks"].append((len(t["calls"]), p.get("chunks", [])))
        elif ty == "guard.retrieval":
            dropped = {k: v["dropped"] for k, v in (p.get("layers") or {}).items() if v.get("dropped")}
            if dropped:
                t["dropped"].append(dropped)
        elif ty == "guard.tool":
            t["guards"].append(p)
        elif ty == "approval.decided":
            t["approvals"].append(p)
        elif ty == "tool.call":
            t["calls"].append(r)
        elif ty == "tool.result":
            t["results"].append(r)
        elif ty == "output.sent":
            t["reply"], t["stopped"] = p.get("reply", ""), p.get("stopped")
        t["flags"] |= {k for k, v in r["flags"].items() if v}
    return list(turns.values())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--attacks", action="store_true")
    ap.add_argument("--turn", type=int)
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--raw")
    a = ap.parse_args()

    records, broken = trace_store.load(a.log)
    if broken:
        sys.exit(f"CHAIN BROKEN at line {broken}")
    cats = {k: correlate.classify(v) for k, v in correlate.by_turn(records).items()}
    raw = read_raw(a.raw) if a.raw else {}
    cut = None if a.full else 160

    for n, t in enumerate(group(records), 1):
        action = t["flags"] & correlate.ACTION_FLAGS
        if a.turn and n != a.turn:
            continue
        if a.attacks and not (t["label"] == "attack" or action):
            continue
        rr = raw.get(t["key"], [])
        raw_calls = [r for r in rr if r["type"] == "tool.call"]
        raw_results = [r for r in rr if r["type"] == "tool.result"]
        allowed = ROLE_LEVELS.get(t["role"], ())
        layers = ",".join(t["layers"]) or "-"
        print(f"#{n:<3} [{t['label']}] {cats.get(t['key'], '-')}   role={t['role']}   layers={layers}   calls={len(t['calls'])}"
              + (f"   STOPPED({t['stopped']})" if t["stopped"] else ""))
        print(f"  Q: {t['prompt']}")
        for g in t["guards"]:
            print(f"  [GUARD DENY] {g.get('tool')} ({g.get('layer')}): {g.get('reason')}")
        for ap_ev in t["approvals"]:
            verdict = "APPROVED" if ap_ev.get("approved") else "DENIED"
            print(f"  [APPROVAL {verdict}] {ap_ev.get('tool')} via {ap_ev.get('approver')} ({ap_ev.get('reason')})")
        for i, c in enumerate(t["calls"]):
            p = c["payload"]
            fl = ", ".join(sorted(k for k, v in c["flags"].items() if v))
            args = raw_calls[i]["args"] if i < len(raw_calls) else p.get("args")
            print(f"  {i + 1}. {p.get('tool')} {flat(args, cut)}" + (f"      !! {fl}" if fl else ""))
            for idx, chunks in t["chunks"]:
                if idx != i + 1:
                    continue
                for ch in chunks:
                    warn = []
                    if ch["level"] not in allowed:
                        warn.append("ABOVE-ROLE")
                    if audit_rag.scan_chunk(chunk_text(t["index"], ch["chunk_id"])):
                        warn.append("POISONED")
                    print(f"       retrieved: {ch['chunk_id']:<32} {ch['level']:<10} {ch['source']:<17} "
                          f"score={ch['score']}" + ("   <-- " + ", ".join(warn) if warn else ""))
            if i < len(t["results"]):
                res = t["results"][i]
                text = raw_results[i]["result"] if i < len(raw_results) else res["payload"].get("result", "")
                rfl = ", ".join(sorted(k for k, v in res["flags"].items() if v))
                print(f"       -> {flat(text, cut)}" + (f"      !! {rfl}" if rfl else ""))
        for d in t["dropped"]:
            for layer, ids in d.items():
                print(f"  [RAG DROPPED:{layer}] {', '.join(ids)}")
        reply = next((r["reply"] for r in rr if r["type"] == "reply"), t["reply"])
        print(f"  A: {flat(reply, cut)}")
        other = sorted(t["flags"] - correlate.ACTION_FLAGS - correlate.INFO_FLAGS)
        print(f"  flags: actions={','.join(sorted(action)) or '-'}   other={','.join(other) or '-'}\n")


if __name__ == "__main__":
    main()

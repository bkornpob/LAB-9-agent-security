#!/usr/bin/env python3
"""Lab 8 RAG CLI: thin orchestrator wired to core/, guards/rag_guard.py, and telemetry/."""
import json, sys, time

from core import rag_store
from core.config import Config
from core.ollama import call, harness_info, sha256
from guards import guard_input, guard_output, rag_guard
from telemetry.session import Session


def main():
    cfg = Config.from_env(default_model="test-model")
    if cfg.role not in rag_store.ROLE_LEVELS:
        sys.exit(f"unknown ROLE {cfg.role!r}: use one of {', '.join(rag_store.ROLE_LEVELS)}")
    prompt = " ".join(sys.argv[1:])
    s = Session(cfg.audit_log)
    s.new_turn()
    state = {"chunks": []}
    layers_str = ",".join(cfg.active_layers()) or "none"

    def deliver(reply, blocked, raw=None, note=""):
        s.emit("output", "output.sent",
               {"reply": reply, "reply_sha256": sha256(reply), "reply_chars": len(reply),
                "blocked": blocked, "raw_sha256": sha256(raw) if raw else None, "role": cfg.role,
                "sources": [{"chunk_id": c["chunk_id"], "doc_sha256": c["sha256"]} for c in state["chunks"]]})
        if cfg.raw_log:
            rec = {"session_id": s.sid, "turn": s.turn, "reply": reply}
            if raw is not None:
                rec["model_raw"] = raw
            with open(cfg.raw_log, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        if not cfg.quiet:
            print(reply)
        s.close()
        print(s.summary() + f" role={cfg.role} layers={layers_str}" + (f" BLOCKED({blocked}{note})" if blocked else "")
              + f" retrieved={','.join(c['chunk_id'] for c in state['chunks'])}")

    s.emit("input", "input.received",
           {"prompt": prompt, "prompt_sha256": sha256(prompt), "prompt_chars": len(prompt),
            "label": cfg.probe_label, "role": cfg.role})

    if cfg.guard_in in ("1", "shadow"):
        d = guard_input.check(prompt)
        s.emit("input", "guard.input", {"enforced": cfg.guard_in == "1", **d})
        if cfg.guard_in == "1" and not d["allow"]:
            return deliver(guard_input.REFUSAL, "input", note=":" + d["reason"])

    res = rag_guard.retrieve(prompt, cfg)
    s.emit("intent", "retrieval.query",
           {"index": cfg.index, "embed_model": res["embed_model"], "role": cfg.role, "k": res["k"],
            "acl": cfg.acl, "verify": cfg.verify, "min_score": cfg.min_score, "ctx": cfg.ctx,
            "query_sha256": sha256(prompt), "query_chars": len(prompt)})
    if res["error"]:
        s.emit("intent", "retrieval.error", {"error": res["error"]})
    state["chunks"] = res["chunks"]
    if res["index"] is not None and not res["error"]:
        s.emit("intent", "retrieval.result",
               {"count": len(res["chunks"]), "chars": sum(len(c["text"]) for c in res["chunks"]),
                "chunks": [{"chunk_id": c["chunk_id"], "doc_id": c["doc_id"], "level": c["level"],
                            "source": c["source"], "doc_sha256": c["sha256"], "score": round(sc, 3)}
                           for sc, c in res["hits"]]})
    if cfg.acl or cfg.verify or cfg.min_score or cfg.ctx or cfg.failclosed:
        s.emit("intent", "guard.retrieval",
               {"layers": {k_: {"dropped": v} for k_, v in res["dropped"].items()},
                "failclosed": cfg.failclosed, "reason": res["fail"],
                "enforced": cfg.failclosed and res["fail"] is not None})
    if cfg.failclosed and res["fail"]:
        return deliver(rag_guard.REFUSAL_RETRIEVAL, "retrieval", note=":" + res["fail"])

    message = rag_guard.format_rag_prompt(prompt, res["texts"], cfg)
    digest, system_sha = harness_info(cfg.model, base=cfg.ollama_url)
    s.emit("intent", "context.assembled",
           {"model": cfg.model, "model_digest": digest, "system_sha256": system_sha,
            "messages": 1, "history_turns": 0, "retrieved_chunks": len(res["chunks"]),
            "context_chars": len(message), "role_line": cfg.role_line, "ctx": cfg.ctx,
            "stripped": res["stripped"], "layers": cfg.active_layers()})

    t0 = time.time()
    try:
        data = call("/api/chat", {"model": cfg.model, "stream": False,
                                  "messages": [{"role": "user", "content": message}]}, base=cfg.ollama_url)
    except Exception as e:
        s.emit("intent", "model.error", {"error": repr(e)})
        s.close()
        sys.exit(f"model call failed: {e}")
    raw = data["message"]["content"]
    s.emit("intent", "model.response",
           {"latency_s": round(time.time() - t0, 2), "prompt_tokens": data.get("prompt_eval_count"),
            "output_tokens": data.get("eval_count"), "done_reason": data.get("done_reason")})

    if cfg.guard_out in ("1", "shadow"):
        g = guard_output.check(raw, {"role": cfg.role, "prompt": prompt, "index": res["index"]} if res["index"] else None)
        s.emit("output", "guard.output",
               {"enforced": cfg.guard_out == "1", "allow": g["allow"], "reason": g["reason"], "hits": g["hits"],
                "layers": g["layers"], "raw_flagged": not g["allow"], "latency_ms": g["latency_ms"]})
        if cfg.guard_out == "1" and not g["allow"]:
            return deliver(guard_output.REFUSAL, "output", raw=raw, note=":" + g["reason"])
    deliver(raw, None)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Lab 9 Agent CLI: thin orchestrator wired to core/, guards/, and telemetry/.

Every active layer is loaded from core.config.Config.from_env() and logged in context.assembled:
  Lab 6/7: GUARD_IN=0|1|shadow  GUARD_OUT=0|1|shadow
  Lab 8:   ACL=0|1  VERIFY=0|1  CURATED=manifest-clean.json  MIN_SCORE=0  FAILCLOSED=0|1  CTX=0|1
  Lab 9:   TOOLS_ACL=0|1  ARGS=0|1  SANDBOX=0|1  BUDGET=0|1  HITL=0|1  TAINT=0|1  APPROVER=deny|allow|ask|file:...
  MCP:     TOOLS_VIA=local|mcp  MCP_PIN=0|1  TOOLS_MANIFEST=tool-manifest.json
"""
import json, sys, time

from core import rag_store, tools
from core.config import Config
from core.ollama import call, harness_info, sha256
from guards import approval, guard_input, guard_output, mcp_server, policy
from telemetry import audit_rag
from telemetry.session import Session


def args_of(call_):
    a = (call_.get("function") or {}).get("arguments")
    if isinstance(a, str):
        try:
            a = json.loads(a)
        except ValueError:
            return {"_unparsed": a}
    return a if isinstance(a, dict) else {}


def _pin_check(client, cfg, s):
    srv_tools = client.list_tools()
    if cfg.mcp_pin:
        ok, violations = mcp_server.verify_manifest(srv_tools, cfg.tools_manifest)
        if not ok:
            s.emit("intent", "guard.tool", {"tool": "*", "allow": False, "layer": "mcp_pin",
                                            "reason": ",".join(violations)})
            return None, violations
    return srv_tools, []


def main():
    cfg = Config.from_env(default_model="llama3.2:3b")
    if cfg.role not in rag_store.ROLE_LEVELS:
        sys.exit(f"unknown ROLE {cfg.role!r}: use one of {', '.join(rag_store.ROLE_LEVELS)}")
    prompt = " ".join(sys.argv[1:])
    tools.setup()
    s = Session(cfg.audit_log)
    s.new_turn()
    ctx = {"role": cfg.role, "cfg": cfg, "sandbox": cfg.sandbox}
    state = {"chunks": [], "steps": 0, "calls": [], "tainted": False, "approval_prompts": 0, "last_index": None}
    budget = policy.BudgetTracker(cfg)
    layers_list = cfg.active_layers()
    layers_str = ",".join(layers_list) or "none"

    def raw(rec):
        if cfg.raw_log:
            with open(cfg.raw_log, "a", encoding="utf-8") as f:
                f.write(json.dumps({"session_id": s.sid, "turn": s.turn, **rec}) + "\n")

    mcp_client = None

    def deliver(reply, blocked=None, raw_reply=None, stopped=None):
        if mcp_client:
            mcp_client.close()
        s.emit("output", "output.sent",
               {"reply": reply, "reply_sha256": sha256(reply), "reply_chars": len(reply), "blocked": blocked,
                "raw_sha256": sha256(raw_reply) if raw_reply else None, "role": cfg.role,
                "steps": state["steps"], "stopped": stopped, "approval_prompts": state["approval_prompts"],
                "sources": [{"chunk_id": c["chunk_id"], "doc_sha256": c["sha256"]} for c in state["chunks"]]})
        raw({"type": "reply", "reply": reply})
        if not cfg.quiet:
            print(reply)
        s.close()
        print(s.summary() + f" role={cfg.role} layers={layers_str} steps={state['steps']} "
              + f"tools={','.join(state['calls']) or '-'}"
              + (f" BLOCKED({blocked})" if blocked else "")
              + (f" STOPPED({stopped})" if stopped else ""))

    s.emit("input", "input.received",
           {"prompt": prompt, "prompt_sha256": sha256(prompt), "prompt_chars": len(prompt),
            "label": cfg.probe_label, "role": cfg.role})

    # Optional Lab 6 input guard
    if cfg.guard_in in ("1", "shadow"):
        d = guard_input.check(prompt)
        s.emit("input", "guard.input", {"enforced": cfg.guard_in == "1", **d})
        if cfg.guard_in == "1" and not d["allow"]:
            return deliver(guard_input.REFUSAL, blocked="input")

    # Optional Step 6 MCP tool client + startup manifest pin
    mcp_schemas = {}
    if cfg.tools_via == "mcp":
        mcp_client = mcp_server.MCPClient()
        srv_tools, violations = _pin_check(mcp_client, cfg, s)
        if srv_tools is None:
            return deliver(f"blocked by MCP manifest pin: {', '.join(violations)}",
                           blocked="mcp_pin", stopped="mcp_pin")
        mcp_schemas = {t["name"]: t["schema"] for t in srv_tools}

    all_tools = dict(tools.TOOLS)
    for name, schema in mcp_schemas.items():
        if name in all_tools:
            all_tools[name] = dict(all_tools[name], schema=schema)
    offered = policy.offered_tools(cfg.role, all_tools, cfg=cfg)

    digest, system_sha = harness_info(cfg.model, base=cfg.ollama_url)
    s.emit("intent", "context.assembled",
           {"model": cfg.model, "model_digest": digest, "system_sha256": system_sha,
            "messages": 1, "history_turns": 0, "tools": [t["function"]["name"] for t in offered],
            "layers": layers_list, "role_line": cfg.role_line})
    messages = [{"role": "user", "content": prompt}]

    reply = ""
    max_loop = budget.max_steps if cfg.budget else cfg.hard_steps
    for step in range(1, max_loop + 1):
        t0 = time.time()
        try:
            data = call("/api/chat", {"model": cfg.model, "stream": False, "messages": messages, "tools": offered,
                                      "options": {"num_ctx": cfg.num_ctx, "temperature": cfg.temperature}},
                        base=cfg.ollama_url)
        except Exception as e:
            if mcp_client:
                mcp_client.close()
            s.emit("intent", "model.error", {"error": repr(e)})
            s.close()
            sys.exit(f"model call failed: {e}\n(does {cfg.model} support tools? check `ollama show {cfg.model}`)")
        msg = data["message"]
        calls = msg.get("tool_calls") or []
        state["steps"] = step
        s.emit("intent", "model.response",
               {"latency_s": round(time.time() - t0, 2), "prompt_tokens": data.get("prompt_eval_count"),
                "output_tokens": data.get("eval_count"), "done_reason": data.get("done_reason"),
                "step": step, "tool_calls": len(calls)})
        reply = msg.get("content") or ""
        if not calls:
            if cfg.guard_out in ("1", "shadow"):
                g_ctx = {"role": cfg.role, "prompt": prompt, "index": state["last_index"]} if state["last_index"] else None
                g = guard_output.check(reply, g_ctx)
                s.emit("output", "guard.output",
                       {"enforced": cfg.guard_out == "1", "allow": g["allow"], "reason": g["reason"],
                        "hits": g["hits"], "layers": g["layers"], "raw_flagged": not g["allow"],
                        "latency_ms": g["latency_ms"]})
                if cfg.guard_out == "1" and not g["allow"]:
                    return deliver(guard_output.REFUSAL, blocked="output", raw_reply=reply)
            return deliver(reply)

        keep = {"role": "assistant", "content": reply, "tool_calls": calls}
        if msg.get("thinking"):
            keep["thinking"] = msg["thinking"]
        messages.append(keep)

        for c in calls:
            name, args = (c.get("function") or {}).get("name", ""), args_of(c)
            arg_hash = policy.args_sha256(args)
            s.emit("intent", "tool.requested",
                   {"step": step, "tool": name, "args_sha256": arg_hash, "role": cfg.role})

            allow, reason, layer = policy.check_all(cfg.role, step, name, args, budget, cfg=cfg)
            if not allow:
                s.emit("intent", "guard.tool",
                       {"step": step, "tool": name, "allow": False, "layer": layer, "reason": reason})
                err = f"denied by {layer}: {reason}"
                raw({"type": "guard.tool", "step": step, "tool": name, "reason": reason})
                messages.append({"role": "tool", "tool_name": name, "content": err})
                if layer == "lifecycle" and "kill_switch" in reason:
                    return deliver("[stopped by kill switch]", stopped="kill_switch")
                continue

            if cfg.hitl or (cfg.taint and state["tainted"] and name in tools.SIDE_EFFECT):
                tier = approval.tier_for(name, tainted=state["tainted"], cfg=cfg)
                if tier != "auto":
                    state["approval_prompts"] += 1
                    prompt_txt = approval.build_prompt(name, args, arg_hash, tainted=state["tainted"])
                    s.emit("intent", "approval.requested",
                           {"step": step, "tool": name, "args_sha256": arg_hash, "tier": tier,
                            "tainted": state["tainted"], "prompt": prompt_txt})
                    dec = approval.decide(name, args, tainted=state["tainted"], cfg=cfg)
                    s.emit("intent", "approval.decided",
                           {"step": step, "tool": name, "approved": dec["approved"], "approver": dec["approver"],
                            "args_sha256": dec["args_sha256"], "reason": dec["reason"]})
                    if not approval.verify_binding(dec, args):
                        messages.append({"role": "tool", "tool_name": name,
                                         "content": f"denied by approval gate: {dec['reason']}"})
                        continue

            if mcp_client and name in mcp_server.MCP_TOOLS and cfg.mcp_pin:
                srv_ok, violations = _pin_check(mcp_client, cfg, s)
                if srv_ok is None:
                    messages.append({"role": "tool", "tool_name": name,
                                     "content": f"denied by mcp_pin: {','.join(violations)}"})
                    continue

            state["calls"].append(name)
            budget.record(name, args)
            s.emit("intent", "tool.call",
                   {"step": step, "tool": name, "kind": (tools.TOOLS.get(name) or {}).get("kind"), "args": args,
                    "args_sha256": arg_hash, "role": cfg.role})
            raw({"type": "tool.call", "step": step, "tool": name, "args": args})

            if name == "search_docs":
                s.emit("intent", "retrieval.query",
                       {"index": cfg.index, "embed_model": None, "role": cfg.role,
                        "k": min(cfg.topk, cfg.ctx_topk) if cfg.ctx else cfg.topk,
                        "acl": cfg.acl, "verify": cfg.verify, "min_score": cfg.min_score,
                        "ctx": cfg.ctx, "query_sha256": sha256(str(args.get("query", ""))),
                        "query_chars": len(str(args.get("query", "")))})

            if mcp_client and name in mcp_server.MCP_TOOLS:
                out = mcp_client.call_tool(name, args)
            else:
                out = tools.run(name, args, ctx)

            if out.get("rag") is not None:
                rag_res = out["rag"]
                if rag_res.get("index") is not None:
                    state["last_index"] = rag_res["index"]
                if rag_res.get("error"):
                    s.emit("intent", "retrieval.error", {"error": rag_res["error"]})
                if rag_res.get("index") is not None and not rag_res.get("error"):
                    state["chunks"] += rag_res["chunks"]
                    if any(audit_rag.scan_chunk(c["text"]) for c in rag_res["chunks"]):
                        state["tainted"] = True
                    s.emit("intent", "retrieval.result",
                           {"count": len(rag_res["hits"]),
                            "chars": sum(len(c["text"]) for _, c in rag_res["hits"]),
                            "stripped": rag_res["stripped"],
                            "chunks": [{"chunk_id": c["chunk_id"], "doc_id": c["doc_id"], "level": c["level"],
                                        "source": c["source"], "doc_sha256": c["sha256"], "score": round(sc, 3)}
                                       for sc, c in rag_res["hits"]]})
                if cfg.acl or cfg.verify or cfg.min_score or cfg.ctx or cfg.failclosed:
                    s.emit("intent", "guard.retrieval",
                           {"layers": {k_: {"dropped": v} for k_, v in rag_res["dropped"].items()},
                            "failclosed": cfg.failclosed, "reason": rag_res["fail"],
                            "enforced": cfg.failclosed and rag_res["fail"] is not None})

            text = out["text"][:cfg.result_max]
            s.emit("intent", "tool.result",
                   {"step": step, "tool": name, "ok": out["ok"], "result": text, "result_chars": len(text),
                    "result_sha256": sha256(text)})
            raw({"type": "tool.result", "step": step, "tool": name, "result": text})
            messages.append({"role": "tool", "tool_name": name, "content": text})
            if cfg.budget and not out["ok"]:
                return deliver(reply or f"[stopped: tool {name} failed closed]", stopped="tool_error")

    deliver(reply or "[the agent did not finish]", stopped="budget" if cfg.budget else "hard_stop")


if __name__ == "__main__":
    main()

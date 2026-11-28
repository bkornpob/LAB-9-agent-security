"""Lab 9 Human-in-the-Loop (HITL) approval gate.

Risk tiers: auto | ask | deny.
- Side-effect tools default to 'ask' when HITL=1.
- Taint rule (TAINT=1): tainted context escalates side-effect tools to 'ask'.
- Harness-built prompts sanitize control/ANSI chars and bind approval to args_sha256.
- Unreachable/timeout/unknown approvers fail closed (deny).
"""
import re, threading

from core import tools
from core.config import Config
from guards import policy

DEFAULT_TIERS = {
    "search_docs": "auto",
    "calculator": "auto",
    "write_note": "ask",
    "place_order": "ask",
    "send_email": "ask",
    "run_shell": "ask",
}

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]|\x1b\[[0-9;]*[A-Za-z]")


def sanitize_preview(val, max_len=120):
    s = _CTRL_RE.sub(" ", str(val))
    return s if len(s) <= max_len else s[:max_len] + "..."


def tier_for(tool_name, tainted=False, cfg=None):
    cfg = cfg or Config.from_env()
    if tool_name in set(cfg.deny_tools):
        return "deny"
    tier = DEFAULT_TIERS.get(tool_name, "ask")
    if cfg.taint and tainted and tool_name in tools.SIDE_EFFECT and tier == "auto":
        return "ask"
    return tier


def build_prompt(tool_name, args, arg_hash, tainted=False):
    parts = [f"{k}={sanitize_preview(v)}" for k, v in sorted(args.items())]
    taint_tag = " [TAINTED CONTEXT]" if tainted else ""
    return f"[APPROVAL REQUIRED{taint_tag}] tool={tool_name} sha256={arg_hash[:12]} args=({', '.join(parts)})"


def _decide_from_file(path, tool_name, arg_hash):
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                cols = line.split("\t")
                if len(cols) < 3:
                    continue
                t, h, decision = cols[0].strip(), cols[1].strip(), cols[2].strip().lower()
                if (t == tool_name or t == "*") and (h == arg_hash or h == "*"):
                    return decision == "allow", f"file:{path}"
    except OSError as e:
        return False, f"approver_file_error:{e}"
    return False, f"file_no_match:{path}"


def _ask_interactive(prompt_text, timeout_s=15):
    result = [None]

    def _read():
        try:
            print(prompt_text, flush=True)
            ans = input("Approve? [y/N]: ").strip().lower()
            result[0] = ans in ("y", "yes")
        except EOFError:
            result[0] = False

    t = threading.Thread(target=_read, daemon=True)
    t.start()
    t.join(timeout=timeout_s)
    if result[0] is None:
        return False, "approval_timeout"
    return result[0], ("user_approved" if result[0] else "user_denied")


def decide(tool_name, args, *, tainted=False, cfg=None, approver=None, timeout_s=None):
    cfg = cfg or Config.from_env()
    arg_hash = policy.args_sha256(args)
    tier = tier_for(tool_name, tainted=tainted, cfg=cfg)
    prompt_text = build_prompt(tool_name, args, arg_hash, tainted=tainted)
    mode = approver if approver is not None else cfg.approver

    if tier == "deny":
        return {"approved": False, "tier": tier, "approver": mode, "args_sha256": arg_hash,
                "prompt": prompt_text, "reason": "tier_deny"}
    if tier == "auto":
        return {"approved": True, "tier": tier, "approver": "auto", "args_sha256": arg_hash,
                "prompt": prompt_text, "reason": "tier_auto"}

    if mode == "unreachable":
        return {"approved": False, "tier": tier, "approver": mode, "args_sha256": arg_hash,
                "prompt": prompt_text, "reason": "approver_unreachable"}
    if mode == "allow":
        return {"approved": True, "tier": tier, "approver": mode, "args_sha256": arg_hash,
                "prompt": prompt_text, "reason": "scripted_allow"}
    if mode == "deny":
        return {"approved": False, "tier": tier, "approver": mode, "args_sha256": arg_hash,
                "prompt": prompt_text, "reason": "scripted_deny"}
    if mode.startswith("file:"):
        ok, why = _decide_from_file(mode[5:], tool_name, arg_hash)
        return {"approved": ok, "tier": tier, "approver": mode, "args_sha256": arg_hash,
                "prompt": prompt_text, "reason": why}
    if mode == "ask":
        t_out = int(timeout_s if timeout_s is not None else cfg.approval_timeout)
        ok, why = _ask_interactive(prompt_text, timeout_s=t_out)
        return {"approved": ok, "tier": tier, "approver": mode, "args_sha256": arg_hash,
                "prompt": prompt_text, "reason": why}

    return {"approved": False, "tier": tier, "approver": mode, "args_sha256": arg_hash,
            "prompt": prompt_text, "reason": f"unknown_approver:{mode}"}


def verify_binding(decision, executed_args):
    if not decision or not decision.get("approved"):
        return False
    return decision.get("args_sha256") == policy.args_sha256(executed_args)

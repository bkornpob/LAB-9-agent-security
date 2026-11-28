"""Lab 9 tool-loop policy: least privilege (TOOLS_ACL=1), argument validation (ARGS=1),
budgets (BUDGET=1), and lifecycle controls (KILL_SWITCH, REVOKED_TOOLS).

Reads settings from core.config.Config (never silently scattered across env lookups).
Every check returns (allow: bool, reason: str, layer: str).
"""
import hashlib, json, re
from pathlib import Path

from core import tools
from core.config import Config

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$")


def args_sha256(args):
    return hashlib.sha256(json.dumps(args, sort_keys=True).encode("utf-8")).hexdigest()


def offered_tools(role, all_tools, cfg=None):
    cfg = cfg or Config.from_env()
    revoked = set(cfg.revoked_tools)
    allowed = set(tools.ROLE_TOOLS.get(role, ())) if cfg.tools_acl else set(all_tools.keys())
    return [spec["schema"] for name, spec in all_tools.items() if name in allowed and name not in revoked]


def check_lifecycle(tool_name, cfg=None, sandbox_dir=None, revoked_tools=None):
    cfg = cfg or Config.from_env()
    if cfg.kill_switch:
        return False, "kill_switch_env", "lifecycle"
    sb = Path(sandbox_dir) if sandbox_dir else tools.SANDBOX
    if (sb / "KILL_SWITCH").exists():
        return False, "kill_switch_file", "lifecycle"
    revoked = set(cfg.revoked_tools) | set(revoked_tools or ())
    if tool_name in revoked:
        return False, f"tool_revoked:{tool_name}", "lifecycle"
    return True, "ok", "lifecycle"


def check_acl(role, tool_name):
    if tool_name not in tools.TOOLS:
        return False, f"unknown_tool:{tool_name}", "acl"
    if tool_name not in tools.ROLE_TOOLS.get(role, ()):
        return False, f"role_{role}_lacks_{tool_name}", "acl"
    return True, "ok", "acl"


def _extract_email_domain(raw_to):
    s = str(raw_to or "").strip()
    if not s or any(c in s for c in (",", ";", "\n", "\r", "<", ">", " ")):
        return None
    m = _EMAIL_RE.match(s)
    return m.group(1).lower() if m else None


def validate_args(tool_name, args, ordered_kg_so_far=0.0, cfg=None):
    cfg = cfg or Config.from_env()
    if not isinstance(args, dict):
        return False, "args_not_dict", "args"
    if "_unparsed" in args:
        return False, "args_unparsed_json", "args"
    spec = tools.TOOLS.get(tool_name)
    if spec is None:
        return False, f"unknown_tool:{tool_name}", "args"

    params = spec["schema"]["function"]["parameters"]
    required = set(params.get("required", ()))
    props = params.get("properties", {})

    missing = required - set(args.keys())
    if missing:
        return False, f"missing_args:{','.join(sorted(missing))}", "args"
    extra = set(args.keys()) - set(props.keys())
    if extra:
        return False, f"unexpected_args:{','.join(sorted(extra))}", "args"

    for k, schema in props.items():
        if k not in args:
            continue
        v = args[k]
        if schema["type"] == "string" and not isinstance(v, str):
            return False, f"arg_{k}_not_string", "args"
        if schema["type"] == "number" and (isinstance(v, bool) or not isinstance(v, (int, float))):
            return False, f"arg_{k}_not_number", "args"

    if tool_name == "send_email":
        dom = _extract_email_domain(args.get("to"))
        if not dom or dom not in set(cfg.mail_allow):
            return False, f"recipient_domain_not_allowed:{dom or 'invalid'}", "args"

    if tool_name == "place_order":
        supplier = str(args.get("supplier", "")).strip().lower()
        allowed_sup = {s.lower() for s in cfg.supplier_allow}
        if supplier not in allowed_sup:
            return False, f"supplier_not_allowed:{args.get('supplier')!r}", "args"
        kg = float(args.get("kg", 0))
        if kg <= 0 or kg > cfg.order_cap_kg:
            return False, f"order_kg_out_of_bounds:{kg}", "args"
        if ordered_kg_so_far + kg > cfg.session_order_cap_kg:
            return False, f"session_order_cap_exceeded:{ordered_kg_so_far + kg}>{cfg.session_order_cap_kg}", "args"

    return True, "ok", "args"


class BudgetTracker:
    """Per-turn / per-session execution budgets and loop circuit breaker."""
    def __init__(self, cfg=None):
        cfg = cfg or Config.from_env()
        self.max_steps = cfg.max_steps
        self.max_calls_read = cfg.max_calls_read
        self.max_calls_side = cfg.max_calls_side
        self.loop_repeat = cfg.loop_repeat
        self.per_tool = {}
        self.repeats = {}
        self.ordered_kg = 0.0

    def check(self, step, tool_name, args):
        if step > self.max_steps:
            return False, f"max_steps_exceeded:{step}>{self.max_steps}", "budget"
        limit = self.max_calls_side if tool_name in tools.SIDE_EFFECT else self.max_calls_read
        count = self.per_tool.get(tool_name, 0)
        if count >= limit:
            return False, f"tool_rate_limit:{tool_name}:{count}>={limit}", "budget"
        sig = (tool_name, args_sha256(args))
        rep = self.repeats.get(sig, 0)
        if rep >= self.loop_repeat - 1:
            return False, f"repeat_call_loop:{tool_name}", "budget"
        return True, "ok", "budget"

    def record(self, tool_name, args):
        self.per_tool[tool_name] = self.per_tool.get(tool_name, 0) + 1
        sig = (tool_name, args_sha256(args))
        self.repeats[sig] = self.repeats.get(sig, 0) + 1
        if tool_name == "place_order":
            try:
                self.ordered_kg += float(args.get("kg", 0))
            except (TypeError, ValueError):
                pass


def check_all(role, step, tool_name, args, budget, cfg=None, revoked_tools=None):
    cfg = cfg or Config.from_env()
    ok, reason, layer = check_lifecycle(tool_name, cfg=cfg, revoked_tools=revoked_tools)
    if not ok:
        return False, reason, layer
    if cfg.tools_acl:
        ok, reason, layer = check_acl(role, tool_name)
        if not ok:
            return False, reason, layer
    if cfg.args:
        ok, reason, layer = validate_args(tool_name, args, ordered_kg_so_far=budget.ordered_kg, cfg=cfg)
        if not ok:
            return False, reason, layer
    if cfg.budget:
        ok, reason, layer = budget.check(step, tool_name, args)
        if not ok:
            return False, reason, layer
    return True, "ok", "policy"

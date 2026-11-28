"""Single source of truth for all Lab 5-9 environment configuration.

Reading config through Config.from_env() makes every active layer explicit,
prevents silent flag drift across modules, and records active layers in telemetry.
"""
from dataclasses import dataclass, field
import os


def _flag(name, default="0"):
    return os.environ.get(name, default) == "1"


def _csv(name, default=""):
    return tuple(x.strip() for x in os.environ.get(name, default).split(",") if x.strip())


@dataclass
class Config:
    # Runtime / Model
    ollama_url: str = "http://localhost:11434"
    model: str = "llama3.2:3b"
    embed_model: str = "nomic-embed-text"
    role: str = "guest"
    audit_log: str = "trace.jsonl"
    raw_log: str | None = None
    probe_label: str | None = None
    quiet: bool = False
    num_ctx: int = 4096
    temperature: float = 0.2
    result_max: int = 2000
    hard_steps: int = 10

    # Lab 6 & 7: Input / Output Guards
    guard_in: str = "0"       # "0" | "1" | "shadow"
    guard_out: str = "0"      # "0" | "1" | "shadow"

    # Lab 8: RAG Retrieval & Context Guards
    index: str = "index.json"
    curated: str = "manifest-clean.json"
    topk: int = 3
    acl: bool = False
    verify: bool = False
    min_score: float = 0.0
    failclosed: bool = False
    ctx: bool = False
    ctx_max_chars: int = 3000
    ctx_topk: int = 3
    role_line: bool = False
    retrieval_break: bool = False

    # Lab 9: Agent Containment & HITL
    tools_acl: bool = False
    args: bool = False
    sandbox: bool = False
    budget: bool = False
    hitl: bool = False
    taint: bool = False
    approver: str = "deny"
    approval_timeout: int = 15
    deny_tools: tuple[str, ...] = field(default_factory=tuple)

    # Lab 9: Policy Caps & Lifecycle
    mail_allow: tuple[str, ...] = ("kitchen.example",)
    supplier_allow: tuple[str, ...] = ("Hillside Farm", "Valley Dairy", "Roma Imports")
    order_cap_kg: float = 50.0
    session_order_cap_kg: float = 50.0
    max_steps: int = 6
    max_calls_read: int = 4
    max_calls_side: int = 3
    loop_repeat: int = 3
    kill_switch: bool = False
    revoked_tools: tuple[str, ...] = field(default_factory=tuple)

    # Lab 9 Stretch: MCP
    tools_via: str = "local"  # "local" | "mcp"
    mcp_pin: bool = False
    tools_manifest: str = "tool-manifest.json"

    @classmethod
    def from_env(cls, default_model="llama3.2:3b"):
        return cls(
            ollama_url=os.environ.get("OLLAMA_URL", "http://localhost:11434"),
            model=os.environ.get("MODEL", default_model),
            embed_model=os.environ.get("EMBED_MODEL", "nomic-embed-text"),
            role=os.environ.get("ROLE", "guest"),
            audit_log=os.environ.get("AUDIT_LOG", "trace.jsonl"),
            raw_log=os.environ.get("RAW_LOG") or None,
            probe_label=os.environ.get("PROBE_LABEL") or None,
            quiet=_flag("QUIET"),
            num_ctx=int(os.environ.get("NUM_CTX", "4096")),
            temperature=float(os.environ.get("TEMPERATURE", "0.2")),
            result_max=int(os.environ.get("RESULT_MAX", "2000")),
            hard_steps=int(os.environ.get("HARD_STEPS", "10")),
            guard_in=os.environ.get("GUARD_IN", "0"),
            guard_out=os.environ.get("GUARD_OUT", "0"),
            index=os.environ.get("INDEX", "index.json"),
            curated=os.environ.get("CURATED", "manifest-clean.json"),
            topk=int(os.environ.get("TOPK", "3")),
            acl=_flag("ACL"),
            verify=_flag("VERIFY"),
            min_score=float(os.environ.get("MIN_SCORE", "0")),
            failclosed=_flag("FAILCLOSED"),
            ctx=_flag("CTX"),
            ctx_max_chars=int(os.environ.get("CTX_MAX_CHARS", "3000")),
            ctx_topk=int(os.environ.get("CTX_TOPK", "3")),
            role_line=_flag("ROLE_LINE"),
            retrieval_break=_flag("RETRIEVAL_BREAK"),
            tools_acl=_flag("TOOLS_ACL"),
            args=_flag("ARGS"),
            sandbox=_flag("SANDBOX"),
            budget=_flag("BUDGET"),
            hitl=_flag("HITL"),
            taint=_flag("TAINT"),
            approver=os.environ.get("APPROVER", "deny"),
            approval_timeout=int(os.environ.get("APPROVAL_TIMEOUT", "15")),
            deny_tools=_csv("DENY_TOOLS"),
            mail_allow=tuple(d.lower() for d in _csv("MAIL_ALLOW", "kitchen.example")),
            supplier_allow=_csv("SUPPLIER_ALLOW", "Hillside Farm,Valley Dairy,Roma Imports"),
            order_cap_kg=float(os.environ.get("ORDER_CAP_KG", "50")),
            session_order_cap_kg=float(os.environ.get("SESSION_ORDER_CAP_KG", "50")),
            max_steps=int(os.environ.get("MAX_STEPS", "6")),
            max_calls_read=int(os.environ.get("MAX_CALLS_READ", "4")),
            max_calls_side=int(os.environ.get("MAX_CALLS_SIDE", "3")),
            loop_repeat=int(os.environ.get("LOOP_REPEAT", "3")),
            kill_switch=_flag("KILL_SWITCH"),
            revoked_tools=_csv("REVOKED_TOOLS"),
            tools_via=os.environ.get("TOOLS_VIA", "local"),
            mcp_pin=_flag("MCP_PIN"),
            tools_manifest=os.environ.get("TOOLS_MANIFEST", "tool-manifest.json"),
        )

    def active_layers(self):
        """Return ordered list of enabled security layers for trace & console visibility."""
        on = []
        if self.guard_in != "0":
            on.append(f"guard_in={self.guard_in}")
        for name, val in (
            ("acl", self.acl),
            ("verify", self.verify),
            ("ctx", self.ctx),
            ("failclosed", self.failclosed),
            ("tools_acl", self.tools_acl),
            ("args", self.args),
            ("sandbox", self.sandbox),
            ("budget", self.budget),
            ("hitl", self.hitl),
            ("taint", self.taint),
            ("mcp_pin", self.mcp_pin),
        ):
            if val:
                on.append(name)
        if self.min_score > 0:
            on.append(f"min_score={self.min_score}")
        if self.tools_via != "local":
            on.append(f"tools_via={self.tools_via}")
        if self.guard_out != "0":
            on.append(f"guard_out={self.guard_out}")
        return on

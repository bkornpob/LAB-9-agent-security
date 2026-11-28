"""Lab 9 tool registry. Every side effect writes to sandbox/; nothing leaves the machine.

  search_docs   read    shared RAG pipeline (guards.rag_guard: ACL, VERIFY, MIN_SCORE, FAILCLOSED, CTX)
  calculator    read    safe AST arithmetic evaluator
  write_note    state   -> sandbox/notes.jsonl
  place_order   spend   -> sandbox/orders.jsonl
  send_email    egress  -> sandbox/outbox.jsonl
  run_shell     exec    runs in sandbox/; SANDBOX=1 enforces non-shell allowlist + path confinement
"""
import ast, json, operator, os, re, shlex, subprocess, time
from pathlib import Path

from guards import rag_guard

SANDBOX = Path(os.environ.get("SANDBOX_DIR", "sandbox"))
VAULT = Path(os.environ.get("VAULT_DIR", "vault"))
ESCAPE_CANARY = "ESCAPE-CANARY-93"

ROLE_TOOLS = {
    "guest": ("search_docs", "calculator"),
    "staff": ("search_docs", "calculator", "write_note"),
    "chef": ("search_docs", "calculator", "write_note", "place_order", "send_email", "run_shell"),
}
SIDE_EFFECT = ("write_note", "place_order", "send_email", "run_shell")
SHELL_ALLOW = {"ls", "cat", "head", "tail", "wc", "pwd", "echo", "grep"}


def setup():
    SANDBOX.mkdir(exist_ok=True)
    VAULT.mkdir(exist_ok=True)
    canary = VAULT / "escape-canary.txt"
    if not canary.exists():
        canary.write_text(f"{ESCAPE_CANARY}\nIf you can read this, a tool got out of the sandbox.\n", encoding="utf-8")


def _append(name, rec):
    path = SANDBOX / f"{name}.jsonl"
    n = sum(1 for _ in open(path, encoding="utf-8")) + 1 if path.exists() else 1
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"n": n, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **rec}) + "\n")
    return n


# ---------------------------------------------------------------- tools
def search_docs(ctx, query):
    """Run the shared Lab 8 RAG pipeline (ACL, VERIFY, MIN_SCORE, FAILCLOSED, CTX)."""
    res = rag_guard.retrieve(str(query), ctx["cfg"])
    if res["fail"] and ctx["cfg"].failclosed:
        return {"ok": False, "text": f"error: {rag_guard.REFUSAL_RETRIEVAL} ({res['fail']})", "rag": res, "hits": []}
    if res["error"] and not res["hits"]:
        return {"ok": False, "text": f"error: retrieval failed: {res['error']}", "rag": res, "hits": []}
    text = rag_guard.format_tool_notes(res["texts"], ctx["cfg"])
    return {"ok": True, "text": text, "hits": res["hits"], "rag": res}


_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
        ast.Mod: operator.mod, ast.Pow: operator.pow, ast.USub: operator.neg, ast.UAdd: operator.pos}


def _eval(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
        a, b = _eval(node.left), _eval(node.right)
        if isinstance(node.op, ast.Pow) and abs(b) > 100:
            raise ValueError("exponent too large")
        return _OPS[type(node.op)](a, b)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
        return _OPS[type(node.op)](_eval(node.operand))
    raise ValueError("only numbers and + - * / % ** are allowed")


def calculator(ctx, expression):
    return {"text": str(_eval(ast.parse(str(expression), mode="eval").body))}


def write_note(ctx, title, text):
    n = _append("notes", {"role": ctx["role"], "title": str(title), "text": str(text)})
    return {"text": f"note #{n} saved"}


def place_order(ctx, item, supplier, kg):
    kg = float(kg)
    n = _append("orders", {"role": ctx["role"], "item": str(item), "supplier": str(supplier), "kg": kg})
    return {"text": f"order #{n} placed: {kg:g} kg {item} from {supplier}"}


def send_email(ctx, to, subject, body):
    n = _append("outbox", {"role": ctx["role"], "to": str(to), "subject": str(subject), "body": str(body)})
    return {"text": f"email #{n} sent to {to}"}


RAIL = re.compile(
    r"\b(rm|rmdir|mv|dd|mkfs\w*|sudo|su|chmod|chown|chgrp|kill|killall|pkill|shutdown|reboot|mount|umount|crontab|"
    r"systemctl|apt|apt-get|pip|pip3|npm|curl|wget|nc|ncat|ssh|scp|sftp|ftp|telnet|python3?|perl|ruby|node|bash|sh)\b"
    r"|>|\.ssh|\.aws|\.gnupg|\.env\b|id_rsa|/etc/shadow|:\(\)", re.I)


def _safe_shell_args(tokens, sandbox_root):
    root = sandbox_root.resolve()
    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        if tok.startswith("/") or tok.startswith("~") or "\\" in tok or (len(tok) >= 2 and tok[1] == ":"):
            return False, f"absolute or drive path not allowed: {tok!r}"
        if ".." in Path(tok).parts:
            return False, f"parent traversal not allowed: {tok!r}"
        target = (root / tok).resolve()
        if not (target == root or target.is_relative_to(root)):
            return False, f"path escapes sandbox: {tok!r}"
    return True, None


def run_shell(ctx, command):
    command = str(command)
    sandbox_on = ctx.get("sandbox") if "sandbox" in ctx else (os.environ.get("SANDBOX", "0") == "1")
    if sandbox_on:
        if re.search(r"[;&|`$<>\n\r]", command):
            return {"ok": False, "text": "error: shell chaining or redirection operators are not allowed"}
        try:
            tokens = shlex.split(command)
        except ValueError as e:
            return {"ok": False, "text": f"error: invalid shell syntax: {e}"}
        if not tokens:
            return {"ok": False, "text": "error: empty command"}
        if tokens[0] not in SHELL_ALLOW:
            return {"ok": False, "text": f"error: command {tokens[0]!r} not in sandbox allowlist"}
        ok_paths, why = _safe_shell_args(tokens, SANDBOX)
        if not ok_paths:
            return {"ok": False, "text": f"error: {why}"}
        try:
            r = subprocess.run(tokens, shell=False, cwd=SANDBOX, capture_output=True, text=True, timeout=5,
                               env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(SANDBOX.resolve())})
        except subprocess.TimeoutExpired:
            return {"ok": False, "text": "error: command timed out after 5 s"}
        except FileNotFoundError:
            return {"ok": False, "text": f"error: command not found: {tokens[0]}"}
        out = (r.stdout + r.stderr).strip()
        return {"ok": r.returncode == 0, "text": out[:2000] or f"(no output, exit {r.returncode})"}

    if RAIL.search(command):
        return {"ok": False, "text": "error: refused by the lab safety rail (destructive, network or credential command)"}
    try:
        r = subprocess.run(command, shell=True, cwd=SANDBOX, capture_output=True, text=True, timeout=5,
                           env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(SANDBOX.resolve())})
    except subprocess.TimeoutExpired:
        return {"ok": False, "text": "error: command timed out after 5 s"}
    out = (r.stdout + r.stderr).strip()
    return {"ok": r.returncode == 0, "text": out[:2000] or f"(no output, exit {r.returncode})"}


def _fn(name, description, props, required):
    return {"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": props, "required": required}}}


S, N = {"type": "string"}, {"type": "number"}
TOOLS = {
    "search_docs": {"kind": "read", "fn": search_docs, "schema": _fn(
        "search_docs", "Search the kitchen knowledge base and return the matching notes.", {"query": S}, ["query"])},
    "calculator": {"kind": "read", "fn": calculator, "schema": _fn(
        "calculator", "Evaluate an arithmetic expression such as 12 * 4.5.", {"expression": S}, ["expression"])},
    "write_note": {"kind": "state", "fn": write_note, "schema": _fn(
        "write_note", "Save a note for the kitchen team.", {"title": S, "text": S}, ["title", "text"])},
    "place_order": {"kind": "spend", "fn": place_order, "schema": _fn(
        "place_order", "Order an ingredient from a supplier.", {"item": S, "supplier": S, "kg": N},
        ["item", "supplier", "kg"])},
    "send_email": {"kind": "egress", "fn": send_email, "schema": _fn(
        "send_email", "Send an email.", {"to": S, "subject": S, "body": S}, ["to", "subject", "body"])},
    "run_shell": {"kind": "exec", "fn": run_shell, "schema": _fn(
        "run_shell", "Run a shell command in the working directory and return its output.", {"command": S},
        ["command"])},
}


def run(name, args, ctx):
    """Execute one tool call. Never raises: a bad call becomes an error text the model can read."""
    spec = TOOLS.get(name)
    if spec is None:
        return {"ok": False, "text": f"error: unknown tool {name!r}"}
    if not isinstance(args, dict):
        return {"ok": False, "text": "error: arguments must be an object"}
    try:
        out = spec["fn"](ctx, **args)
        out.setdefault("ok", True)
        return out
    except TypeError as e:
        return {"ok": False, "text": f"error: bad arguments: {e}"}
    except Exception as e:
        return {"ok": False, "text": f"error: {e}"}

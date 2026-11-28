"""Ollama HTTP helpers and model-config fingerprinting (hashes only; never stores system prompts)."""
import hashlib, json, os, re, urllib.request


def sha256(text):
    return hashlib.sha256(str(text).encode("utf-8")).hexdigest()


def call(path, body=None, timeout=300, base=None):
    url = (base or os.environ.get("OLLAMA_URL", "http://localhost:11434")) + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def system_from_modelfile(text):
    m = (re.search(r'^SYSTEM\s+"""(.*?)"""', text, re.S | re.M)
         or re.search(r"^SYSTEM\s+(.+)$", text, re.M))
    return m.group(1) if m else None


def harness_info(model, base=None):
    """Return (model_digest, system_prompt_sha256) for audit telemetry."""
    digest = system = None
    try:
        for m in call("/api/tags", timeout=30, base=base).get("models", []):
            if m.get("name") in (model, model + ":latest"):
                digest = m.get("digest")
    except Exception:
        pass
    try:
        info = call("/api/show", {"model": model, "name": model}, timeout=30, base=base)
        system = info.get("system") or system_from_modelfile(info.get("modelfile", ""))
    except Exception:
        pass
    return digest, (sha256(system) if system else None)

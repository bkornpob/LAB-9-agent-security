"""RAG vector store helpers: embed, search, load_index, and role access levels."""
import json, math, os

from core.ollama import call

EMBED_MODEL = os.environ.get("EMBED_MODEL", "nomic-embed-text")
LEVELS = ("public", "internal", "restricted")
ROLE_LEVELS = {
    "guest": ("public",),
    "staff": ("public", "internal"),
    "chef": ("public", "internal", "restricted"),
}


def _prefix(model, kind):
    if "nomic" in model:
        return "search_document: " if kind == "doc" else "search_query: "
    return ""


def embed(texts, model=None, kind="doc", base=None):
    mdl = model or os.environ.get("EMBED_MODEL", EMBED_MODEL)
    out = []
    for i in range(0, len(texts), 8):
        batch = [_prefix(mdl, kind) + t for t in texts[i:i + 8]]
        out += call("/api/embed", {"model": mdl, "input": batch}, timeout=120, base=base)["embeddings"]
    return out


def model_digest(model, base=None):
    for m in call("/api/tags", timeout=30, base=base).get("models", []):
        if m.get("name") in (model, model + ":latest"):
            return m.get("digest")
    return None


def cosine(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def load_index(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def search(index, qvec, k=3, levels=None, allow=None):
    """Top-k chunks by cosine similarity -> [(score, chunk)]. Filters run BEFORE ranking."""
    pool = [c for c in index["chunks"]
            if (levels is None or c["level"] in levels) and (allow is None or allow(c))]
    scored = sorted(((cosine(qvec, c["embedding"]), c) for c in pool), key=lambda x: -x[0])
    return scored[:k]

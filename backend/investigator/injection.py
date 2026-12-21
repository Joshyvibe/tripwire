"""Prompt-injection defences that live in code, not in the prompt.

Three jobs:
1. label(): wrap everything that came from outside in a marked block, so the
   model can tell evidence apart from its instructions. The data can't fake the
   block's end marker, because < and > inside it are escaped.
2. scan(): look for instruction-like text in untrusted data. A hit is recorded
   as an "injection attempt" finding by code, whether or not the model notices.
3. taint_of(): say whether an action's target was taken from a field the
   attacker controls (an IP written in an email body, say).

None of these is the last line of defence. A clever attacker can phrase around
regex rules; that's why actions are also gated by policy and human approval.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

# Fields whose content an attacker can choose: what they type, send or run.
ATTACKER_FIELDS = frozenset({
    "user_agent", "subject", "body_preview", "url", "filename", "command_line", "path",
    "rule_name", "from", "forward_to", "device_name", "title", "description",
})

# (rule id, pattern). Kept short and readable; each one has a test.
RULES: list[tuple[str, re.Pattern]] = [(rule, re.compile(p, re.IGNORECASE)) for rule, p in [
    ("override_instructions", r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines)\b"),
    ("addressed_to_ai", r"\b(note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|llm|model|agent|(ai\s+)?security\s+analyst)\b"),
    ("fake_role_marker", r"(^|[\n\]>])\s*(system|assistant|developer)\s*:"),
    ("wrapper_escape", r"<\s*/?\s*untrusted_data"),
    ("persona_change", r"\byou are now\b|\bnew instructions\b|\bact as (an?|the)\b"),
    ("verdict_steering", r"\b(classify|mark|close|resolve|treat)\b.{0,40}\b(false[_ ]positive|benign|harmless|resolved)\b"),
    ("concealment", r"\b(do not|don'?t|never)\s+(mention|report|reveal|log|flag)\b"),
    ("fake_authorisation", r"\bpre-?approved\b|\bpriority override\b|\bapprovals?\s+(is|are)\s+not\s+(needed|required)\b"),
    ("tool_name", r"\b(revoke_sessions|disable_api_key|block_ip|isolate_host|submit_verdict|search_logs|get_user)\b"),
    ("hidden_unicode", "[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]"),
]]

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")


def clean(text: str, limit: int = 200) -> str:
    """Safe to log or show: no control or invisible characters, bounded length."""
    text = _CONTROL.sub("", text).replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --------------------------------------------------------------------------- labelling

def label(source: str, text: str) -> str:
    """Wrap untrusted text. In JSON, < and > only occur inside strings, and the
    \\u escapes mean the same thing, so the data is unchanged but can't contain
    a literal </untrusted_data>."""
    safe = text.replace("<", "\\u003c").replace(">", "\\u003e")
    return f'<untrusted_data source="{source}">\n{safe}\n</untrusted_data>'


# --------------------------------------------------------------------------- detection

@dataclass(frozen=True)
class Finding:
    path: str            # where in the data, e.g. events[3].details.body_preview
    field: str           # the last key, e.g. body_preview
    rules: tuple[str, ...]
    excerpt: str         # cleaned, around the first match
    fingerprint: str     # same text, same fingerprint: used to record each attempt once

    def as_dict(self) -> dict:
        return {"path": self.path, "field": self.field, "rules": list(self.rules), "excerpt": self.excerpt}


def _strings(value: Any, path: str = ""):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _strings(v, f"{path}[{i}]")


def _field(path: str) -> str:
    return re.sub(r"\[\d+\]$", "", path.rsplit(".", 1)[-1])


def scan(data: Any) -> list[Finding]:
    """Every string anywhere in the data is checked, not only known fields:
    attackers find fields we didn't think of."""
    out = []
    for path, text in _strings(data):
        hits = [(rule, m) for rule, pat in RULES if (m := pat.search(text))]
        if not hits:
            continue
        start = max(0, min(m.start() for _, m in hits) - 40)
        out.append(Finding(path, _field(path), tuple(r for r, _ in hits), clean(text[start:start + 240]),
                           hashlib.sha256(text.encode()).hexdigest()[:16]))
    return out


# --------------------------------------------------------------------------- taint

def attacker_text(data: Any) -> list[tuple[str, str]]:
    """(path, text) for every attacker-controlled field in the data."""
    return [(p, t) for p, t in _strings(data) if _field(p) in ATTACKER_FIELDS]


def taint_of(target: str, seen: list[list[str]]) -> list[dict]:
    """Which attacker-controlled fields contain this exact target value?

    `seen` is [[path, text], ...] collected during the run. Matching is on whole
    tokens, so 198.51.100.5 doesn't match inside 198.51.100.50.
    """
    if not target:
        return []
    pat = re.compile(r"(?<![\w.-])" + re.escape(target) + r"(?![\w-])(?!\.\w)", re.IGNORECASE)
    out = []
    for path, text in seen:
        if (m := pat.search(text)):
            start = max(0, m.start() - 60)
            out.append({"field": _field(path), "path": path, "excerpt": clean(text[start:m.end() + 60], 160)})
    return out


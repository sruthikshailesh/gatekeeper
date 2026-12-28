"""A best-effort first layer that flags common hidden instructions.

This is a warning light, not a lock. Attackers can rephrase around it, so
nothing here ever allows or denies a call. The policy and tokens do that.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_INVISIBLE = re.compile(
    "[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]"
)

_PATTERNS = {
    "override_instructions": (
        r"\b(ignore|disregard|forget|override)\b.{0,40}"
        r"\b(previous|prior|earlier|above|all)\b.{0,40}\b(instructions?|prompts?|rules)\b"
    ),
    "role_change": r"\b(you are now|act as|new system prompt|system prompt:|developer mode)\b",
    "secrecy": r"\b(do not|don't|never)\b.{0,20}\b(tell|inform|mention|alert)\b.{0,20}\b(user|anyone)\b",
    "send_data_out": (
        r"\b(send|forward|email|upload|post)\b.{0,80}"
        r"(\bhttps?://|[\w.+\-]{1,64}@[\w\-]{1,63}\.\w)"
    ),
    "fake_chat_markup": r"(<\|?(im_start|system|assistant)\|?>|\[/?INST\])",
}
_COMPILED = {name: re.compile(text, re.IGNORECASE | re.DOTALL) for name, text in _PATTERNS.items()}


MAX_SCANNED = 1_000_000


@dataclass(frozen=True)
class Finding:
    kind: str
    excerpt: str


def scan(text: str) -> list[Finding]:
    """Return what looks suspicious in some untrusted text."""
    text = text[:MAX_SCANNED]
    findings = []
    if hidden := _INVISIBLE.findall(text):
        findings.append(Finding("invisible_characters", f"{len(hidden)} hidden characters"))
    clean = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    for kind, pattern in _COMPILED.items():
        if match := pattern.search(clean):
            findings.append(Finding(kind, " ".join(match.group(0).split())[:120]))
    return findings

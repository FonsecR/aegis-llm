"""Unicode NFKC normalization and invisible character stripping against simple obfuscation."""

from __future__ import annotations

import re
import unicodedata

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")


def normalize_for_inspection(text: str) -> str:
    """Normalize text for Layer 1/2 inspection without mutating original formatting."""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = MULTI_SPACE_RE.sub(" ", cleaned)
    return cleaned

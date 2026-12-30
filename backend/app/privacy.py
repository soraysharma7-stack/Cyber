"""Server-side privacy and secret redaction engine."""

from __future__ import annotations

import re
from typing import Any, Tuple

BUILTIN_PATTERNS: dict[str, list[tuple[str, re.Pattern[str]]]] = {
    "api_keys": [
        ("API_KEY", re.compile(r"\b(?:sk|pk|rk|ghp|gho|xoxb|xoxp|AKIA)[-_A-Za-z0-9]{12,}\b")),
        (
            "CREDENTIAL",
            re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|bearer)\s*[:=]\s*['\"]?[\w./+:-]{8,}['\"]?"),
        ),
        ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*")),
    ],
    "passwords": [
        ("PASSWORD", re.compile(r"(?i)\b(?:password|passwd|pwd|secret)\s*[:=]\s*['\"]?[^\s'\",;]{4,}['\"]?")),
    ],
    "tokens": [
        ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
        ("ENROLL_TOKEN", re.compile(r"\bfrg_enr_[A-Za-z0-9_-]{12,}\b")),
        ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ],
    "emails": [
        ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ],
    "phone_numbers": [
        ("PHONE", re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)")),
    ],
    "financial": [
        ("CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
        ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ],
    "ip_addresses": [
        ("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ],
}

DEFAULT_CATEGORIES = ["api_keys", "passwords", "tokens", "emails", "phone_numbers", "financial"]


def redact_text(
    text: str,
    categories: list[str] | None = None,
    custom_patterns: list[str] | None = None,
) -> Tuple[str, list[str]]:
    if not text:
        return text, []
    active = categories if categories is not None else DEFAULT_CATEGORIES
    output = text
    detected: set[str] = set()

    for cat in active:
        for label, pattern in BUILTIN_PATTERNS.get(cat, []):
            def _replace(_match, _label=label):
                detected.add(_label)
                return f"[REDACTED:{_label}]"
            output = pattern.sub(_replace, output)

    for raw_pattern in custom_patterns or []:
        raw_pattern = raw_pattern.strip()
        if not raw_pattern:
            continue
        try:
            compiled = re.compile(raw_pattern)
        except re.error:
            continue
        if compiled.search(output):
            detected.add("CUSTOM")
            output = compiled.sub("[REDACTED:CUSTOM]", output)

    return output, sorted(detected)


def redact_object(
    obj: Any,
    categories: list[str] | None = None,
    custom_patterns: list[str] | None = None,
) -> Tuple[Any, list[str]]:
    found: set[str] = set()

    def _walk(value: Any, key_name: str = "") -> Any:
        lower_key = key_name.lower()
        if isinstance(value, str):
            if any(s in lower_key for s in ("password", "secret", "api_key", "token", "private_key")) and value:
                found.add("SECRET_FIELD")
                return "[REDACTED:SECRET_FIELD]"
            cleaned, cats = redact_text(value, categories=categories, custom_patterns=custom_patterns)
            found.update(cats)
            return cleaned
        if isinstance(value, list):
            return [_walk(item) for item in value]
        if isinstance(value, dict):
            return {k: _walk(v, k) for k, v in value.items()}
        return value

    return _walk(obj), sorted(found)

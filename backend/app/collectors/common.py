from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

REDACT_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|authorization)\b(\s*[:=]\s*)([^\s,;]+)"
)
CLI_SECRET_PATTERN = re.compile(r"(?i)(--?(?:password|passwd|token|secret|api-key|apikey)(?:=|\s+))([^\s]+)")


@dataclass
class CollectorResult:
    name: str
    status: str = "ok"
    events_created: int = 0
    details: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def redact_text(text: str) -> str:
    text = REDACT_PATTERN.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    return CLI_SECRET_PATTERN.sub(lambda m: f"{m.group(1)}[REDACTED]", text)


def redact_cmdline(cmdline: list[str] | str | None, max_length: int = 800) -> str:
    if not cmdline:
        return ""
    value = " ".join(cmdline) if isinstance(cmdline, list) else str(cmdline)
    value = redact_text(value)
    return value[:max_length]

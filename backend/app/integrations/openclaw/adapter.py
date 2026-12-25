from __future__ import annotations

import json
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ...config import PROJECT_ROOT, Settings, get_settings
from ..subprocess_env import safe_subprocess_env

logger = logging.getLogger("traceos.openclaw")


class OpenClawUnavailable(RuntimeError):
    pass


class OpenClawError(RuntimeError):
    pass


@dataclass
class OpenClawStatus:
    available: bool
    binary: str | None
    version: str | None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"available": self.available, "binary": self.binary, "version": self.version, "error": self.error}


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract the first JSON object from an agent response, tolerating code fences."""
    if not text or not text.strip():
        raise ValueError("Empty agent response")
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, flags=re.DOTALL | re.IGNORECASE)
    if fence:
        cleaned = fence.group(1)
    try:
        value = json.loads(cleaned)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("Agent response contains no JSON object")
    value = json.loads(cleaned[start : end + 1])
    if not isinstance(value, dict):
        raise ValueError("Agent response JSON is not an object")
    return value


class OpenClawAdapter:
    """Thin adapter around the documented `openclaw agent` CLI (tested interface, not a custom API)."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def _binary(self) -> str | None:
        candidate = self.settings.openclaw_bin
        if Path(candidate).is_file():
            return candidate
        return shutil.which(candidate)

    def _child_env(self) -> dict[str, str]:
        extra: dict[str, str] = {}
        data_dir = getattr(self.settings, "resolved_data_dir", None)
        if data_dir is not None:
            extra["TRACEOS_DATA_DIR"] = str(data_dir)
        env_name = getattr(self.settings, "env", None)
        if env_name:
            extra["TRACEOS_ENV"] = str(env_name)
        return safe_subprocess_env(extra)

    def detect(self) -> OpenClawStatus:
        binary = self._binary()
        if not binary:
            return OpenClawStatus(available=False, binary=None, version=None, error="OpenClaw CLI was not found on PATH.")
        try:
            proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=10, check=False, shell=False, cwd=str(PROJECT_ROOT), env=self._child_env())
        except (OSError, subprocess.TimeoutExpired) as exc:
            return OpenClawStatus(available=False, binary=binary, version=None, error=f"OpenClaw version check failed: {exc}")
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:300]
            return OpenClawStatus(available=False, binary=binary, version=None, error=f"OpenClaw version check returned {proc.returncode}: {detail}")
        version = (proc.stdout or proc.stderr or "").strip().splitlines()[0][:200] if (proc.stdout or proc.stderr) else "unknown"
        return OpenClawStatus(available=True, binary=binary, version=version, error=None)

    def investigate(self, prompt: str, *, agent: str | None = None, timeout: int | None = None, local: bool | None = None) -> dict[str, Any]:
        binary = self._binary()
        if not binary:
            raise OpenClawUnavailable("OpenClaw CLI was not found on PATH. Install OpenClaw and configure the traceos agent.")
        agent_id = agent or self.settings.openclaw_agent
        timeout_seconds = int(timeout if timeout is not None else self.settings.openclaw_timeout_seconds)
        use_local = self.settings.openclaw_local if local is None else local
        # Documented interface: openclaw agent --agent <id> --message-file - --json [--local] --timeout <seconds>
        cmd = [binary, "agent", "--agent", agent_id, "--message-file", "-", "--json", "--timeout", str(timeout_seconds)]
        if use_local:
            cmd.append("--local")
        logger.info("Invoking OpenClaw agent", extra={"event": "openclaw.invoke", "status": "starting"})
        try:
            proc = subprocess.run(
                cmd,
                input=prompt,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds + 30,
                check=False,
                shell=False,
                cwd=str(PROJECT_ROOT),
                env=self._child_env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise OpenClawError(f"OpenClaw agent exceeded the {timeout_seconds + 30}s process deadline.") from exc
        except OSError as exc:
            raise OpenClawError(f"Could not start OpenClaw CLI: {exc}") from exc

        stdout = (proc.stdout or "").strip()
        stderr = (proc.stderr or "").strip()
        if proc.returncode != 0:
            detail = stderr[:800] or stdout[:800] or "no diagnostic output"
            raise OpenClawError(f"OpenClaw agent exited with code {proc.returncode}: {detail}")
        try:
            envelope = json.loads(stdout)
        except json.JSONDecodeError as exc:
            # Some versions may prefix diagnostics. Try the largest JSON object region.
            start, end = stdout.find("{"), stdout.rfind("}")
            if start == -1 or end <= start:
                raise OpenClawError(f"OpenClaw did not return JSON on stdout: {stdout[:500]}") from exc
            try:
                envelope = json.loads(stdout[start : end + 1])
            except json.JSONDecodeError as nested_exc:
                raise OpenClawError(f"OpenClaw returned invalid JSON: {nested_exc}") from nested_exc

        if isinstance(envelope, dict) and envelope.get("ok") is False:
            error = envelope.get("error") or {}
            raise OpenClawError(f"OpenClaw reported an error: {str(error.get('message') if isinstance(error, dict) else error)[:800]}")

        result = envelope.get("result") if isinstance(envelope.get("result"), dict) else envelope
        final_text = ""
        for candidate in (envelope.get("final"), result.get("final") if isinstance(result, dict) else None):
            if isinstance(candidate, str) and candidate.strip():
                final_text = candidate
                break
        if not final_text:
            payloads = result.get("payloads") if isinstance(result, dict) else None
            if payloads is None:
                payloads = envelope.get("payloads")
            if isinstance(payloads, list):
                parts = []
                for item in payloads:
                    if isinstance(item, dict) and isinstance(item.get("text"), str):
                        parts.append(item["text"])
                    elif isinstance(item, str):
                        parts.append(item)
                final_text = "\n".join(parts)
        if not final_text.strip():
            raise OpenClawError("OpenClaw completed but returned no final assistant text.")

        meta: dict[str, Any] = {}
        if isinstance(result.get("meta"), dict):
            meta.update(result["meta"])
        if isinstance(envelope.get("meta"), dict):
            meta.update(envelope["meta"])
        return {
            "final": final_text,
            "envelope_keys": sorted(envelope.keys()) if isinstance(envelope, dict) else [],
            "model": result.get("model") or envelope.get("model"),
            "provider": result.get("provider") or envelope.get("provider"),
            "session_id": result.get("sessionId") or envelope.get("sessionId"),
            "meta": meta,
            "stderr_present": bool(stderr),
        }

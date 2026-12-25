from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from ...config import PROJECT_ROOT, Settings, get_settings
from ..subprocess_env import safe_subprocess_env

logger = logging.getLogger("traceos.openshell")


@dataclass
class OpenShellStatus:
    available: bool
    binary: str | None
    version: str | None
    policy_path: str
    policy_present: bool
    policy_lint: str
    policy_lint_output: str
    runtime_backend: str | None
    enforcement_active: bool
    enforcement_mode: str
    explanation: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class OpenShellAdapter:
    """Detects NVIDIA OpenShell. Never reports enforcement unless a real sandbox was verified externally."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.policy_path = PROJECT_ROOT / "integrations" / "openshell" / "traceos-policy.yaml"

    def _binary(self) -> str | None:
        candidate = self.settings.openshell_bin
        if Path(candidate).is_file():
            return candidate
        return shutil.which(candidate)

    def detect(self) -> OpenShellStatus:
        binary = self._binary()
        policy_present = self.policy_path.is_file()
        if not binary:
            return OpenShellStatus(
                available=False,
                binary=None,
                version=None,
                policy_path=str(self.policy_path),
                policy_present=policy_present,
                policy_lint="not_run",
                policy_lint_output="",
                runtime_backend=None,
                enforcement_active=False,
                enforcement_mode="development_tool_guard_only",
                explanation=(
                    "NVIDIA OpenShell CLI was not found. TraceOS is enforcing its own read-only tool guard, which logs allowed and denied tool calls. "
                    "That guard is NOT OpenShell kernel enforcement. The included policy file is untested on this host."
                ),
            )

        version = None
        try:
            proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=8, check=False, shell=False, cwd=str(PROJECT_ROOT), env=safe_subprocess_env())
            output = (proc.stdout or proc.stderr or "").strip()
            version = output.splitlines()[0][:200] if output else ("unknown" if proc.returncode == 0 else None)
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.warning("OpenShell version check failed: %s", exc)

        lint = "not_run"
        lint_output = ""
        if policy_present:
            try:
                proc = subprocess.run(
                    [binary, "policy", "lint", str(self.policy_path)],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                    shell=False,
                    cwd=str(PROJECT_ROOT),
                    env=safe_subprocess_env(),
                )
                combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
                lint_output = combined[:1200]
                lint = "passed" if proc.returncode == 0 else f"failed (exit {proc.returncode})"
            except (OSError, subprocess.TimeoutExpired) as exc:
                lint = "error"
                lint_output = str(exc)[:600]

        runtime_backend = None
        for backend in ("docker", "podman"):
            if shutil.which(backend):
                runtime_backend = backend
                break

        # We cannot prove kernel enforcement from detection alone. A sandbox must be started and tested separately.
        return OpenShellStatus(
            available=True,
            binary=binary,
            version=version,
            policy_path=str(self.policy_path),
            policy_present=policy_present,
            policy_lint=lint,
            policy_lint_output=lint_output,
            runtime_backend=runtime_backend,
            enforcement_active=False,
            enforcement_mode="openshell_detected_sandbox_not_started",
            explanation=(
                "OpenShell CLI is installed. This API only runs offline policy lint; it did not start a sandbox and does not claim kernel enforcement. "
                "Start the sandbox with the included policy and record the result externally. TraceOS tool calls remain protected by the logged development tool guard."
            ),
        )

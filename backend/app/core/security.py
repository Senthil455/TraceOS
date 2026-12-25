from __future__ import annotations

import fnmatch
import hashlib
import hmac
import os
import secrets
from pathlib import Path

from ..config import Settings, get_settings

PROTECTED_BASENAMES = {
    ".env",
    ".env.local",
    ".npmrc",
    "admin_token",
    "traceos.db",
    "traceos.db-wal",
    "traceos.db-shm",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "authorized_keys",
}
PROTECTED_PATTERNS = (".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*admin_token*", "traceos.db*", "*.sqlite", "*.sqlite3", "*.sqlite-wal", "*.sqlite-shm")


class ToolAccessDenied(PermissionError):
    def __init__(self, resource: str, reason: str):
        self.resource = resource
        self.reason = reason
        super().__init__(f"Access denied for {resource!r}: {reason}")


def load_admin_token(settings: Settings | None = None) -> tuple[str, str]:
    """Return (token, source). A random token is generated if none is configured."""
    settings = settings or get_settings()
    if settings.admin_token and settings.admin_token.strip():
        return settings.admin_token.strip(), "environment"
    token_file = settings.admin_token_file
    if token_file.exists():
        value = token_file.read_text(encoding="utf-8").strip()
        if value:
            return value, "data/admin_token"
    token = secrets.token_urlsafe(36)
    token_file.parent.mkdir(parents=True, exist_ok=True)
    token_file.write_text(token, encoding="utf-8")
    try:
        os.chmod(token_file, 0o600)
    except OSError:
        pass
    return token, "generated: data/admin_token"


def token_matches(candidate: str, settings: Settings | None = None) -> bool:
    expected, _ = load_admin_token(settings)
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def resolve_candidate(path_value: str, base_dir: Path | None = None) -> Path:
    raw = Path(path_value).expanduser()
    if not raw.is_absolute() and base_dir is not None:
        raw = base_dir / raw
    # Resolve symlinks for existing files and symlinked parents for new files.
    try:
        return raw.resolve(strict=False)
    except OSError as exc:
        raise ToolAccessDenied(path_value, f"path cannot be resolved: {exc}") from exc


def is_protected_path(path: Path) -> bool:
    name = path.name.lower()
    if name in PROTECTED_BASENAMES:
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in PROTECTED_PATTERNS)


def ensure_authorized_path(
    path_value: str,
    authorized_roots: list[Path],
    *,
    allow_protected: bool = False,
    base_dir: Path | None = None,
) -> Path:
    """Resolve a path and prove that it is inside an allowed root.

    Raises ToolAccessDenied for traversal, symlink escape, outside roots and
    protected secret files. No shell is involved.
    """
    if not path_value or "\x00" in path_value:
        raise ToolAccessDenied(str(path_value), "empty or invalid path")
    resolved = resolve_candidate(path_value, base_dir)
    roots = [Path(root).expanduser().resolve(strict=False) for root in authorized_roots]
    if not any(_is_relative_to(resolved, root) for root in roots):
        raise ToolAccessDenied(str(path_value), "path is outside the authorized evidence roots")
    if not allow_protected and is_protected_path(resolved):
        raise ToolAccessDenied(str(path_value), "protected credential or database path")
    return resolved


def ensure_safe_relative(relative: str) -> str:
    if not relative or relative.startswith(("/", "\\")) or ".." in Path(relative).parts:
        raise ValueError("relative path must not contain traversal")
    normalized = Path(relative).as_posix()
    if normalized in ("", ".") or ":" in normalized:
        raise ValueError("invalid relative path")
    return normalized


def canonical_hash(value: str | bytes) -> str:
    data = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, max_bytes: int = 20 * 1024 * 1024) -> tuple[str, bool]:
    """Hash a file. Returns (digest, complete). Oversized files are partially hashed and marked incomplete."""
    digest = hashlib.sha256()
    remaining = max_bytes
    complete = True
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            if len(chunk) > remaining:
                digest.update(chunk[:remaining])
                complete = False
                break
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest(), complete

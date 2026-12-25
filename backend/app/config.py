from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"


class Settings(BaseSettings):
    """Runtime configuration. Secrets come from the environment or data/admin_token."""

    model_config = SettingsConfigDict(
        env_prefix="TRACEOS_",
        env_file=(PROJECT_ROOT / ".env", BACKEND_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "TraceOS"
    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    data_dir: Path = BACKEND_ROOT / "data"
    database_url: str | None = None
    admin_token: str | None = None
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173"
    allowed_roots: str = ""
    openclaw_bin: str = "openclaw"
    openclaw_agent: str = "traceos"
    openclaw_timeout_seconds: int = 120
    openclaw_local: bool = True
    openshell_bin: str = "openshell"
    scheduler_enabled: bool = True
    frontend_dist: Path = PROJECT_ROOT / "frontend" / "dist"
    log_level: str = "INFO"

    @property
    def resolved_data_dir(self) -> Path:
        return Path(self.data_dir).expanduser().resolve()

    @property
    def db_path(self) -> Path:
        return self.resolved_data_dir / "traceos.db"

    @property
    def sqlalchemy_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{self.db_path.as_posix()}"

    @property
    def reports_dir(self) -> Path:
        return self.resolved_data_dir / "reports"

    @property
    def demo_lab_dir(self) -> Path:
        return self.resolved_data_dir / "demo_lab"

    @property
    def admin_token_file(self) -> Path:
        return self.resolved_data_dir / "admin_token"

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def allowed_root_list(self) -> list[Path]:
        raw = [item.strip() for item in self.allowed_roots.split(";") if item.strip()]
        if not raw:
            raw = [str(self.demo_lab_dir)]
        roots = [Path(item).expanduser().resolve() for item in raw]
        roots.append(self.resolved_data_dir)
        # Preserve order and remove duplicates.
        unique: list[Path] = []
        for root in roots:
            if root not in unique:
                unique.append(root)
        return unique


def validate_production_settings(settings: Settings) -> None:
    """Fail fast on unsafe or incomplete production configuration."""
    if settings.env.strip().lower() != "production":
        return
    problems: list[str] = []
    token = (settings.admin_token or "").strip()
    if not token:
        problems.append("TRACEOS_ADMIN_TOKEN must be set in production. Do not rely on the auto-generated token file.")
    elif len(token) < 32:
        problems.append("TRACEOS_ADMIN_TOKEN must be at least 32 characters in production.")
    raw_roots = [item.strip() for item in settings.allowed_roots.split(";") if item.strip()]
    if not raw_roots:
        problems.append("TRACEOS_ALLOWED_ROOTS must list at least one approved absolute directory in production.")
    for item in raw_roots:
        candidate = Path(item).expanduser()
        if not candidate.is_absolute():
            problems.append(f"TRACEOS_ALLOWED_ROOTS entry is not absolute: {item}")
            continue
        resolved = candidate.resolve(strict=False)
        if resolved == Path(resolved.anchor):
            problems.append(f"TRACEOS_ALLOWED_ROOTS must not include a filesystem root: {item}")
    if "*" in settings.cors_origin_list:
        problems.append("TRACEOS_CORS_ORIGINS must not contain a wildcard in production.")
    if settings.database_url and settings.database_url.strip().lower() in {"sqlite://", "sqlite:///:memory:", "sqlite://"}:
        problems.append("TRACEOS_DATABASE_URL must point to durable storage in production.")
    if problems:
        raise RuntimeError("TraceOS production configuration is invalid:\n- " + "\n- ".join(problems))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    settings.resolved_data_dir.mkdir(parents=True, exist_ok=True)
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    return settings


def reset_settings_cache() -> None:
    get_settings.cache_clear()

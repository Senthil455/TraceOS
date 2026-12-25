from __future__ import annotations

import os

# Only non-secret process settings are forwarded to optional CLI integrations.
# In particular TRACEOS_ADMIN_TOKEN and cloud/provider credentials are not passed.
ALLOWED_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "TERM",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "OPENCLAW_HOME",
    "OPENCLAW_STATE_DIR",
    "OPENCLAW_CONFIG_PATH",
)


def safe_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {key: os.environ[key] for key in ALLOWED_ENV_KEYS if key in os.environ}
    if extra:
        for key, value in extra.items():
            if key in ALLOWED_ENV_KEYS or key.startswith(("OPENCLAW_", "TRACEOS_OPENCLAW_")):
                env[key] = str(value)
    return env

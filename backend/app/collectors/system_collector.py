from __future__ import annotations

import os
import platform
import socket
from datetime import datetime, timezone

import psutil
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import SystemMetric
from .common import CollectorResult


class SystemCollector:
    name = "system_collector"

    def collect(self, db: Session) -> CollectorResult:
        result = CollectorResult(name=self.name)
        settings = get_settings()
        now = datetime.now(timezone.utc)
        try:
            cpu = float(psutil.cpu_percent(interval=None))
            memory = float(psutil.virtual_memory().percent)
            disk = float(psutil.disk_usage(str(settings.resolved_data_dir)).percent)
        except (psutil.Error, OSError) as exc:
            result.status = "limited"
            result.errors.append(f"System resource collection failed: {exc}")
            return result
        load_1m = None
        try:
            load_1m = float(os.getloadavg()[0])
        except (AttributeError, OSError):
            pass
        details = {
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": psutil.cpu_count(logical=True),
            "boot_time": datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat(),
            "memory_available_bytes": int(psutil.virtual_memory().available),
            "data_dir_disk_free_bytes": int(psutil.disk_usage(str(settings.resolved_data_dir)).free),
        }
        db.add(SystemMetric(cpu_percent=cpu, memory_percent=memory, disk_percent=disk, load_1m=load_1m, details=details, captured_at=now))
        result.details = {"cpu_percent": cpu, "memory_percent": memory, "disk_percent": disk, "load_1m": load_1m, "hostname": details["hostname"]}
        return result

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import psutil
from sqlalchemy.orm import Session

from ..models import CollectorState, NetworkObservation
from ..services.event_service import add_event
from .common import CollectorResult

STATE_KEY = "network_collector_state"


class NetworkCollector:
    name = "network_collector"

    def collect(self, db: Session) -> CollectorResult:
        result = CollectorResult(name=self.name)
        now = datetime.now(timezone.utc)
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError) as exc:
            result.status = "limited"
            result.details = {"supported": False, "reason": f"Connection metadata is not available: {exc}"}
            return result

        listening: dict[str, dict[str, Any]] = {}
        established = 0
        for conn in connections:
            if conn.status == psutil.CONN_LISTEN:
                addr = conn.laddr
                port = getattr(addr, "port", None)
                ip = getattr(addr, "ip", None) or getattr(addr, "host", None)
                if port is None:
                    continue
                key = f"{ip}:{port}"
                listening[key] = {"address": ip, "port": int(port), "family": str(conn.family), "pid": conn.pid}
            elif conn.status == psutil.CONN_ESTABLISHED:
                established += 1

        ports = sorted({int(item["port"]) for item in listening.values()})
        db.add(
            NetworkObservation(
                listening_ports=sorted(listening.values(), key=lambda item: (item["port"], str(item["address"]))),
                established_count=established,
                details={"connection_count": len(connections), "metadata_only": True},
                captured_at=now,
            )
        )

        state = db.get(CollectorState, STATE_KEY)
        initialized = bool(state and state.value.get("initialized"))
        previous_ports = set((state.value.get("ports") if state else []) or [])
        current_ports = {str(port) for port in ports}
        new_ports = sorted(current_ports - previous_ports, key=lambda p: int(p))
        closed_ports = sorted(previous_ports - current_ports, key=lambda p: int(p)) if initialized else []

        if initialized:
            for port in new_ports:
                matches = [item for item in listening.values() if int(item["port"]) == int(port)]
                add_event(
                    db,
                    timestamp=now,
                    category="network",
                    event_type="network_listen_started",
                    source="psutil",
                    resource_type="network_port",
                    resource=f"port:{port}",
                    title=f"New listening port observed: {port}",
                    description=f"A new local listening socket appeared on port {port}. This is metadata only, not proof of compromise.",
                    severity="low",
                    payload={"port": int(port), "bindings": matches, "new_ports": new_ports},
                )
                result.events_created += 1
            for port in closed_ports:
                add_event(
                    db,
                    timestamp=now,
                    category="network",
                    event_type="network_listen_stopped",
                    source="psutil",
                    resource_type="network_port",
                    resource=f"port:{port}",
                    title=f"Listening port closed: {port}",
                    description=f"Local listening socket on port {port} is no longer observed.",
                    severity="informational",
                    payload={"port": int(port), "closed_ports": closed_ports},
                )
                result.events_created += 1

        if state is None:
            db.add(CollectorState(key=STATE_KEY, value={"initialized": True, "ports": sorted(current_ports, key=lambda p: int(p))}, updated_at=now))
        else:
            state.value = {"initialized": True, "ports": sorted(current_ports, key=lambda p: int(p))}
            state.updated_at = now

        result.details = {
            "supported": True,
            "listening_ports": ports,
            "established_connections": established,
            "new_ports": new_ports,
            "closed_ports": closed_ports,
            "initial_silent_baseline": not initialized,
        }
        return result

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse
import socket

import httpx

from probekit.core.config import EngagementConfig, OutputConfig
from probekit.core.events import Event, EventStore
from probekit.core.payloads import BasePayload, DnsResolvePayload, HttpRequestPayload, TcpConnectPayload
from probekit.core.plugin import PluginManifest
from probekit.core.policy import PolicyError, check_plugin_allowed, ensure_live_authorized, target_in_scope


@dataclass(frozen=True)
class ExecutionResult:
    status: str
    data: dict[str, Any]


class PluginContext:
    def __init__(
        self,
        *,
        mode: str,
        engagement: EngagementConfig,
        output: OutputConfig,
        session_id: str,
        event_store: EventStore,
        manifest: PluginManifest,
    ) -> None:
        self.mode = mode
        self.engagement = engagement
        self.output = output
        self.session_id = session_id
        self.event_store = event_store
        self.manifest = manifest

    def emit_event(self, type: str, level: str, message: str, data: dict[str, Any]) -> None:
        event = Event(
            ts=EventStore.now_ts(),
            session_id=self.session_id,
            type=type,
            plugin=self.manifest.name,
            level=level,
            message=message,
            data=data,
        )
        self.event_store.append(event)

    def finding(self, severity: str, target: str | None, evidence: dict[str, Any]) -> None:
        self.emit_event(
            type="finding",
            level="info",
            message="Finding recorded",
            data={"severity": severity, "target": target, "evidence": evidence},
        )

    def execute(self, payload: BasePayload) -> ExecutionResult:
        check_plugin_allowed(self.engagement, payload.risk, [payload.capability])
        if payload.capability not in self.manifest.capabilities:
            raise PolicyError(f"Plugin capability '{payload.capability}' not declared in manifest")

        if not target_in_scope(payload.target, self.engagement.targets):
            raise PolicyError(f"Target '{payload.target}' is outside engagement scope")

        self.emit_event(
            type="action.planned",
            level="info",
            message=f"Planned {payload.kind}",
            data={"payload": payload.__dict__},
        )

        if self.mode == "dry-run":
            return ExecutionResult(status="planned", data={"planned": True})

        ensure_live_authorized(self.engagement)

        if isinstance(payload, DnsResolvePayload):
            results: dict[str, list[str]] = {}
            for record_type in payload.record_types:
                try:
                    info = socket.getaddrinfo(payload.target, None, type=socket.SOCK_STREAM)
                except socket.gaierror:
                    info = []
                records = sorted({item[4][0] for item in info})
                results[record_type] = records
            result = ExecutionResult(status="executed", data={"records": results})
        elif isinstance(payload, HttpRequestPayload):
            timeout = self.engagement.policy.timeout_seconds
            with httpx.Client(timeout=timeout, follow_redirects=payload.follow_redirects) as client:
                response = client.request(payload.method, payload.url)
                if response.status_code == 405 and payload.method.upper() == "HEAD":
                    response = client.request("GET", payload.url)
            result = ExecutionResult(
                status="executed",
                data={
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "url": str(response.url),
                },
            )
        elif isinstance(payload, TcpConnectPayload):
            timeout = self.engagement.policy.timeout_seconds
            try:
                with socket.create_connection((payload.host, payload.port), timeout=timeout):
                    reachable = True
            except OSError:
                reachable = False
            result = ExecutionResult(status="executed", data={"reachable": reachable})
        else:
            raise PolicyError(f"Unknown payload kind: {payload.kind}")

        self.emit_event(
            type="action.executed",
            level="info",
            message=f"Executed {payload.kind}",
            data={"payload": payload.__dict__, "result": result.data},
        )
        return result

    def hostname_from_url(self, url: str) -> str:
        parsed = urlparse(url)
        return parsed.hostname or url

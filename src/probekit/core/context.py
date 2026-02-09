from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from probekit.core.config import EngagementConfig, OutputConfig
from probekit.core.events import Event, EventStore
from probekit.core.plugin import PluginManifest
from probekit.core.policy import PolicyError
from probekit.primitives import ExecutionResult, Primitive, PrimitiveExecutor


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
        self._executor = PrimitiveExecutor(
            mode=mode,
            engagement=engagement,
            event_store=event_store,
            session_id=session_id,
            actor=manifest.name,
        )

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

    def execute(self, primitive: Primitive) -> ExecutionResult:
        if primitive.capability not in self.manifest.capabilities:
            reason = f"Plugin capability '{primitive.capability}' not declared in manifest"
            self.emit_event("policy.denied", "error", reason, {"capability": primitive.capability})
            raise PolicyError(reason)
        return self._executor.execute(primitive)

    def hostname_from_url(self, url: str) -> str:
        parsed = urlparse(url)
        return parsed.hostname or url

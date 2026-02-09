from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import subprocess
from typing import Any
import shutil

import httpx

from probekit.adapters import get_adapter
from probekit.adapters.base import AdapterEvent, AdapterError
from probekit.core.config import EngagementConfig
from probekit.core.events import Event, EventStore
from probekit.core.policy import PolicyError, PolicyEvaluator, ensure_live_authorized, target_in_scope
from probekit.primitives.models import (
    DnsResolve,
    ExternalToolRun,
    HttpRequest,
    IntrusivePrimitive,
    Primitive,
    TcpConnect,
)
import socket


@dataclass(frozen=True)
class ExecutionResult:
    status: str
    data: dict[str, Any]


class PrimitiveExecutor:
    def __init__(
        self,
        *,
        mode: str,
        engagement: EngagementConfig,
        event_store: EventStore,
        session_id: str,
        actor: str | None,
    ) -> None:
        self.mode = mode
        self.engagement = engagement
        self.event_store = event_store
        self.session_id = session_id
        self.actor = actor
        self.policy = PolicyEvaluator(engagement)

    def execute(self, primitive: Primitive, *, confirm: bool = False) -> ExecutionResult:
        decision = self.policy.allow_primitive(primitive.risk, primitive.capability)
        if not decision.allowed:
            self._emit_policy_denied(primitive, decision.reason or "Policy denied primitive")
            raise PolicyError(decision.reason or "Policy denied primitive")

        if self.policy.requires_confirmation(primitive.confirm_class) and not confirm:
            reason = f"Primitive '{primitive.kind}' requires confirmation class '{primitive.confirm_class}'"
            self._emit_policy_denied(primitive, reason)
            raise PolicyError(reason)

        self._ensure_within_limits(primitive)
        self._ensure_targets_in_scope(primitive)

        self._emit_event(
            type="action.planned",
            level="info",
            message=f"Planned {primitive.kind}",
            data={"primitive": self._primitive_payload(primitive)},
        )

        if self.mode == "dry-run":
            return ExecutionResult(status="planned", data={"planned": True})

        ensure_live_authorized(self.engagement)

        if isinstance(primitive, DnsResolve):
            result = self._execute_dns(primitive)
        elif isinstance(primitive, HttpRequest):
            result = self._execute_http(primitive)
        elif isinstance(primitive, TcpConnect):
            result = self._execute_tcp(primitive)
        elif isinstance(primitive, ExternalToolRun):
            result = self._execute_external_tool(primitive)
        elif isinstance(primitive, IntrusivePrimitive):
            raise PolicyError("Intrusive primitives are not implemented by default")
        else:
            raise PolicyError(f"Unknown primitive kind: {primitive.kind}")

        self._emit_event(
            type="action.executed",
            level="info",
            message=f"Executed {primitive.kind}",
            data={"primitive": self._primitive_payload(primitive), "result": result.data},
        )
        return result

    def _emit_event(self, *, type: str, level: str, message: str, data: dict[str, Any]) -> None:
        event = Event(
            ts=EventStore.now_ts(),
            session_id=self.session_id,
            type=type,
            plugin=self.actor,
            level=level,
            message=message,
            data=data,
        )
        self.event_store.append(event)

    def _emit_policy_denied(self, primitive: Primitive, reason: str) -> None:
        self._emit_event(
            type="policy.denied",
            level="error",
            message=reason,
            data={"primitive": self._primitive_payload(primitive), "reason": reason},
        )

    def _primitive_payload(self, primitive: Primitive) -> dict[str, Any]:
        payload = asdict(primitive)
        payload.update(primitive.metadata())
        return payload

    def _ensure_targets_in_scope(self, primitive: Primitive) -> None:
        targets = primitive.scope_targets()
        if not targets:
            reason = f"Primitive '{primitive.kind}' requires at least one target"
            self._emit_policy_denied(primitive, reason)
            raise PolicyError(reason)
        for target in targets:
            if not target_in_scope(target, self.engagement.targets):
                reason = f"Target '{target}' is outside engagement scope"
                self._emit_policy_denied(primitive, reason)
                raise PolicyError(reason)

    def _ensure_within_limits(self, primitive: Primitive) -> None:
        max_actions = self.engagement.policy.limits.max_actions_per_session
        if max_actions is None:
            return
        events = self.event_store.read_all()
        count = sum(
            1
            for event in events
            if event.get("session_id") == self.session_id and event.get("type") == "action.planned"
        )
        if count >= max_actions:
            reason = f"Session action limit reached ({max_actions}) before running {primitive.kind}"
            self._emit_policy_denied(primitive, reason)
            raise PolicyError(reason)

    def _execute_dns(self, primitive: DnsResolve) -> ExecutionResult:
        results: dict[str, list[str]] = {}
        for record_type in primitive.record_types:
            try:
                info = socket.getaddrinfo(primitive.target, None, type=socket.SOCK_STREAM)
            except socket.gaierror:
                info = []
            records = sorted({item[4][0] for item in info})
            results[record_type] = records
        return ExecutionResult(status="executed", data={"records": results})

    def _execute_http(self, primitive: HttpRequest) -> ExecutionResult:
        timeout = self.engagement.policy.limits.timeout_seconds
        with httpx.Client(timeout=timeout, follow_redirects=primitive.follow_redirects) as client:
            response = client.request(primitive.method, primitive.url)
            if response.status_code == 405 and primitive.method.upper() == "HEAD":
                response = client.request("GET", primitive.url)
        return ExecutionResult(
            status="executed",
            data={
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "url": str(response.url),
            },
        )

    def _execute_tcp(self, primitive: TcpConnect) -> ExecutionResult:
        timeout = self.engagement.policy.limits.timeout_seconds
        try:
            with socket.create_connection((primitive.host, primitive.port), timeout=timeout):
                reachable = True
        except OSError:
            reachable = False
        return ExecutionResult(status="executed", data={"reachable": reachable})

    def _execute_external_tool(self, primitive: ExternalToolRun) -> ExecutionResult:
        adapter = get_adapter(primitive.adapter_id)
        if adapter.required_tool and not shutil.which(adapter.required_tool):
            message = f"Required tool '{adapter.required_tool}' is not available"
            self._emit_event(
                type="adapter.unavailable",
                level="error",
                message=message,
                data={"adapter": adapter.id, "required_tool": adapter.required_tool},
            )
            raise PolicyError(message)

        for capability in adapter.capabilities:
            if capability not in self.engagement.policy.allowed_capabilities:
                reason = f"Capability '{capability}' is not allowed by policy"
                self._emit_event(
                    type="policy.denied",
                    level="error",
                    message=reason,
                    data={"adapter": adapter.id, "reason": reason},
                )
                raise PolicyError(reason)

        if adapter.risk not in self.engagement.policy.allowed_risks:
            reason = f"Risk '{adapter.risk}' is not allowed by policy"
            self._emit_event(
                type="policy.denied",
                level="error",
                message=reason,
                data={"adapter": adapter.id, "reason": reason},
            )
            raise PolicyError(reason)

        command = adapter.build_command(primitive.args)
        timeout = self.engagement.policy.limits.timeout_seconds
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            stdout_hash = _hash_text(stdout)
            stderr_hash = _hash_text(stderr)
            result_data = {
                "adapter": adapter.id,
                "command": command,
                "exit_code": None,
                "stdout_hash": stdout_hash,
                "stderr_hash": stderr_hash,
                "error": "timeout",
            }
            return ExecutionResult(status="failed", data=result_data)

        parsed = self._emit_adapter_events(adapter, completed.stdout, completed.stderr, completed.returncode)
        result_data = {
            "adapter": adapter.id,
            "command": command,
            "exit_code": completed.returncode,
            "stdout_hash": _hash_text(completed.stdout),
            "stderr_hash": _hash_text(completed.stderr),
            "parsed_events": parsed,
        }
        return ExecutionResult(status="executed", data=result_data)

    def _emit_adapter_events(
        self, adapter, stdout: str, stderr: str, exit_code: int
    ) -> list[dict[str, Any]]:
        try:
            events = adapter.parse_output(stdout, stderr, exit_code)
        except AdapterError as exc:
            self._emit_event(
                type="adapter.error",
                level="error",
                message=str(exc),
                data={"adapter": adapter.id},
            )
            return []
        summaries: list[dict[str, Any]] = []
        for item in events:
            if not isinstance(item, AdapterEvent):
                continue
            self._emit_event(type=item.type, level=item.level, message=item.message, data=item.data)
            summaries.append({"type": item.type, "level": item.level, "message": item.message, "data": item.data})
        return summaries


def _hash_text(text: str) -> str:
    return sha256(text.encode("utf-8")).hexdigest()

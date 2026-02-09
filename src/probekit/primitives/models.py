from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse
import uuid


def _new_id() -> str:
    return str(uuid.uuid4())


@dataclass(frozen=True)
class Primitive:
    id: str = field(default_factory=_new_id)
    kind: str = "primitive"
    capability: str = "unknown"
    risk: str = "passive"
    noise: str = "low"
    reversible: bool = True
    confirm_class: str | None = None

    def scope_targets(self) -> list[str]:
        return []

    def metadata(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "capability": self.capability,
            "risk": self.risk,
            "noise": self.noise,
            "reversible": self.reversible,
            "confirm_class": self.confirm_class,
        }


@dataclass(frozen=True)
class DnsResolve(Primitive):
    target: str = ""
    record_types: list[str] = field(default_factory=lambda: ["A", "AAAA"])
    kind: str = "dns.resolve"
    capability: str = "dns-query"
    risk: str = "passive"
    noise: str = "low"
    reversible: bool = True

    def scope_targets(self) -> list[str]:
        return [self.target]


@dataclass(frozen=True)
class TcpConnect(Primitive):
    host: str = ""
    port: int = 0
    kind: str = "tcp.connect"
    capability: str = "tcp-connect"
    risk: str = "active"
    noise: str = "medium"
    reversible: bool = True

    def scope_targets(self) -> list[str]:
        return [self.host]


@dataclass(frozen=True)
class HttpRequest(Primitive):
    url: str = ""
    method: str = "HEAD"
    follow_redirects: bool = False
    kind: str = "http.request"
    capability: str = "http-read"
    risk: str = "active"
    noise: str = "low"
    reversible: bool = True

    def scope_targets(self) -> list[str]:
        parsed = urlparse(self.url)
        host = parsed.hostname or self.url
        return [host]


@dataclass(frozen=True)
class ExternalToolRun(Primitive):
    adapter_id: str = ""
    args: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    kind: str = "external.run"
    capability: str = "external-tool"
    risk: str = "active"
    noise: str = "medium"
    reversible: bool = True

    def scope_targets(self) -> list[str]:
        return list(self.targets)


@dataclass(frozen=True)
class IntrusivePrimitive(Primitive):
    details: dict[str, Any] = field(default_factory=dict)
    kind: str = "intrusive.placeholder"
    capability: str = "intrusive"
    risk: str = "intrusive"
    noise: str = "high"
    reversible: bool = False
    confirm_class: str | None = "intrusive"

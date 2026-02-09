from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class BasePayload:
    kind: str
    capability: str
    risk: str
    target: str


@dataclass(frozen=True)
class DnsResolvePayload(BasePayload):
    record_types: list[str] = field(default_factory=lambda: ["A", "AAAA"])


@dataclass(frozen=True)
class HttpRequestPayload(BasePayload):
    url: str
    method: str = "HEAD"
    follow_redirects: bool = False


@dataclass(frozen=True)
class TcpConnectPayload(BasePayload):
    host: str
    port: int

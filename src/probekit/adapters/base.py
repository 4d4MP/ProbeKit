from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


class AdapterError(RuntimeError):
    pass


@dataclass(frozen=True)
class AdapterEvent:
    type: str
    level: str
    message: str
    data: dict[str, Any]


class Adapter(Protocol):
    id: str
    required_tool: str | None
    capabilities: list[str]
    risk: str

    def build_command(self, args: list[str]) -> list[str]:
        ...

    def parse_output(self, stdout: str, stderr: str, exit_code: int) -> list[AdapterEvent]:
        ...

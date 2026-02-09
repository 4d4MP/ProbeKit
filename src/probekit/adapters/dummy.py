from __future__ import annotations

from dataclasses import dataclass, field

from probekit.adapters.base import AdapterEvent


@dataclass(frozen=True)
class DummyAdapter:
    id: str = "dummy"
    required_tool: str | None = None
    capabilities: list[str] = field(default_factory=lambda: ["external-tool"])
    risk: str = "active"

    def build_command(self, args: list[str]) -> list[str]:
        return ["echo", "dummy", *args]

    def parse_output(self, stdout: str, stderr: str, exit_code: int) -> list[AdapterEvent]:
        return [
            AdapterEvent(
                type="finding",
                level="info",
                message="Dummy adapter executed",
                data={"severity": "info", "target": None, "evidence": {"stdout": stdout.strip()}},
            )
        ]

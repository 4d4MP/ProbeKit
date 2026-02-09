from __future__ import annotations

from dataclasses import dataclass, field

from probekit.adapters.base import AdapterEvent, AdapterError


@dataclass(frozen=True)
class NmapAdapter:
    id: str = "nmap"
    required_tool: str | None = "nmap"
    capabilities: list[str] = field(default_factory=lambda: ["external-tool", "tcp-connect"])
    risk: str = "active"

    def build_command(self, args: list[str]) -> list[str]:
        if not args:
            raise AdapterError("nmap adapter requires at least one argument")
        return ["nmap", *args]

    def parse_output(self, stdout: str, stderr: str, exit_code: int) -> list[AdapterEvent]:
        if exit_code != 0 and stderr.strip():
            return [
                AdapterEvent(
                    type="adapter.error",
                    level="error",
                    message="nmap reported errors",
                    data={"stderr": stderr.strip()},
                )
            ]
        return [
            AdapterEvent(
                type="adapter.notice",
                level="info",
                message="nmap completed",
                data={"stdout_preview": stdout.splitlines()[:5]},
            )
        ]

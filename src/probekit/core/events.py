from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class Event:
    ts: str
    session_id: str
    type: str
    plugin: str | None
    level: str
    message: str
    data: dict[str, Any]


class EventStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.write_text("")

    @staticmethod
    def now_ts() -> str:
        return datetime.now(timezone.utc).isoformat()

    def append(self, event: Event) -> None:
        record = {
            "ts": event.ts,
            "session_id": event.session_id,
            "type": event.type,
            "plugin": event.plugin,
            "level": event.level,
            "message": event.message,
            "data": event.data,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True))
            handle.write("\n")

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        events: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            events.append(json.loads(line))
        return events


def events_from_dicts(items: Iterable[dict[str, Any]]) -> list[Event]:
    results: list[Event] = []
    for item in items:
        results.append(
            Event(
                ts=item["ts"],
                session_id=item["session_id"],
                type=item["type"],
                plugin=item.get("plugin"),
                level=item["level"],
                message=item["message"],
                data=item.get("data", {}),
            )
        )
    return results

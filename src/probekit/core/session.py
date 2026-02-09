from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any
import uuid

import yaml

from probekit.core.events import Event, EventStore


class SessionError(RuntimeError):
    pass


@dataclass(frozen=True)
class SessionMeta:
    session_id: str
    started_at: str
    engagement_hash: str
    output_hash: str


def hash_file(path: Path) -> str:
    digest = sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def load_session_meta(path: Path) -> SessionMeta:
    if not path.exists():
        raise SessionError("Session has not been started")
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict):
        raise SessionError("Invalid session meta format")
    try:
        return SessionMeta(
            session_id=str(data["session_id"]),
            started_at=str(data["started_at"]),
            engagement_hash=str(data["engagement_hash"]),
            output_hash=str(data["output_hash"]),
        )
    except KeyError as exc:
        raise SessionError("Session meta missing required fields") from exc


def start_session(
    session_path: Path,
    event_store: EventStore,
    engagement_path: Path,
    output_path: Path,
) -> SessionMeta:
    session_path.parent.mkdir(parents=True, exist_ok=True)
    session_id = uuid.uuid4().hex
    started_at = datetime.now(timezone.utc).isoformat()
    engagement_hash = hash_file(engagement_path)
    output_hash = hash_file(output_path)

    meta = {
        "session_id": session_id,
        "started_at": started_at,
        "engagement_hash": engagement_hash,
        "output_hash": output_hash,
    }
    session_path.write_text(yaml.safe_dump(meta, sort_keys=False))

    event_store.append(
        Event(
            ts=EventStore.now_ts(),
            session_id=session_id,
            type="session.started",
            plugin=None,
            level="info",
            message="Session started",
            data={"engagement": str(engagement_path), "output": str(output_path)},
        )
    )

    return SessionMeta(
        session_id=session_id,
        started_at=started_at,
        engagement_hash=engagement_hash,
        output_hash=output_hash,
    )

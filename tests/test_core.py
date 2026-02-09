from __future__ import annotations

from pathlib import Path

import pytest

from probekit.core.config import ConfigError, load_engagement
from probekit.core.events import Event, EventStore
from probekit.core.policy import PolicyError, check_plugin_allowed


def test_load_engagement_validation(tmp_path: Path) -> None:
    engagement_path = tmp_path / "engagement.yaml"
    engagement_path.write_text("engagement: {}")
    with pytest.raises(ConfigError):
        load_engagement(engagement_path)


def test_event_store_writes_event(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    store = EventStore(events_path)
    store.append(
        Event(
            ts="2024-01-01T00:00:00Z",
            session_id="session",
            type="test",
            plugin=None,
            level="info",
            message="hello",
            data={"ok": True},
        )
    )
    data = store.read_all()
    assert data[0]["message"] == "hello"


def test_policy_gate(tmp_path: Path) -> None:
    engagement_path = tmp_path / "engagement.yaml"
    engagement_path.write_text(
        """
engagement:
  id: "eng-001"
  client: "Test"
  authorised: false
scope:
  - "example.com"
policy:
  allowed_risks:
    - "passive"
  allowed_capabilities:
    - "dns-query"
  tcp_connect_ports:
    - 80
  udp_connect_ports:
    - 53
  max_concurrency: 1
  timeout_seconds: 1.0
"""
    )
    engagement = load_engagement(engagement_path)
    with pytest.raises(PolicyError):
        check_plugin_allowed(engagement, "active", ["dns-query"])


def test_port_range_parsing(tmp_path: Path) -> None:
    engagement_path = tmp_path / "engagement.yaml"
    engagement_path.write_text(
        """
engagement:
  id: "eng-002"
  client: "Test"
  authorised: false
scope:
  - "example.com"
policy:
  allowed_risks:
    - "passive"
  allowed_capabilities:
    - "tcp-connect"
  tcp_connect_ports:
    - "8000-8002"
    - 443
  udp_connect_ports:
    - "53-54"
  max_concurrency: 1
  timeout_seconds: 1.0
"""
    )
    engagement = load_engagement(engagement_path)
    assert engagement.policy.tcp_connect_ports == [443, 8000, 8001, 8002]
    assert engagement.policy.udp_connect_ports == [53, 54]

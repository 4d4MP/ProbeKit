from __future__ import annotations

from pathlib import Path

import pytest

from probekit.core.config import ConfigError, load_engagement
from probekit.core.events import Event, EventStore
from probekit.core.policy import PolicyError, check_plugin_allowed
from probekit.primitives import ExternalToolRun, HttpRequest, PrimitiveExecutor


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


def test_policy_denied_emits_event(tmp_path: Path) -> None:
    engagement_path = tmp_path / "engagement.yaml"
    engagement_path.write_text(
        """
engagement:
  id: "eng-003"
  client: "Test"
  authorised: false
scope:
  - "example.com"
policy:
  allowed_risks:
    - "passive"
  allowed_capabilities:
    - "dns-query"
  limits:
    max_concurrent_actions: 1
    timeout_seconds: 1.0
"""
    )
    engagement = load_engagement(engagement_path)
    store = EventStore(tmp_path / "events.jsonl")
    executor = PrimitiveExecutor(
        mode="dry-run",
        engagement=engagement,
        event_store=store,
        session_id="session",
        actor="test",
    )
    with pytest.raises(PolicyError):
        executor.execute(HttpRequest(url="https://example.com"))
    events = store.read_all()
    assert any(event["type"] == "policy.denied" for event in events)


def test_external_tool_run_records_findings(tmp_path: Path, monkeypatch) -> None:
    engagement_path = tmp_path / "engagement.yaml"
    engagement_path.write_text(
        """
engagement:
  id: "eng-004"
  client: "Test"
  authorised: true
scope:
  - "example.com"
policy:
  allowed_risks:
    - "active"
  allowed_capabilities:
    - "external-tool"
  limits:
    max_concurrent_actions: 1
    timeout_seconds: 1.0
"""
    )
    engagement = load_engagement(engagement_path)
    store = EventStore(tmp_path / "events.jsonl")

    class DummyCompleted:
        def __init__(self) -> None:
            self.stdout = "dummy output"
            self.stderr = ""
            self.returncode = 0

    def fake_run(*args, **kwargs):
        return DummyCompleted()

    monkeypatch.setattr("subprocess.run", fake_run)

    executor = PrimitiveExecutor(
        mode="live",
        engagement=engagement,
        event_store=store,
        session_id="session",
        actor="test",
    )
    primitive = ExternalToolRun(adapter_id="dummy", args=["--ok"], targets=["example.com"])
    result = executor.execute(primitive)
    assert result.status == "executed"
    events = store.read_all()
    assert any(event["type"] == "finding" for event in events)

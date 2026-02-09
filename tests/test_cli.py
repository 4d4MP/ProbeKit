from __future__ import annotations

from pathlib import Path
import json

import yaml
from typer.testing import CliRunner

from probekit.cli import app


runner = CliRunner()


def read_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_init_creates_workspace(tmp_path: Path) -> None:
    with runner.isolated_filesystem(temp_dir=tmp_path) as fs:
        result = runner.invoke(app, ["init"])
        assert result.exit_code == 0
        base = Path(fs)
        assert (base / "engagement.yaml").exists()
        assert (base / "output_conf.yaml").exists()
        assert (base / "plugins" / "core.scope.validate" / "plugin.yaml").exists()
        assert (base / "playbooks" / "quick-recon.yaml").exists()
        assert (base / "profiles" / "safe-default.yaml").exists()
        assert (base / "events" / "events.jsonl").exists()
        assert (base / "session" / "session.meta.yaml").exists()


def test_session_start_writes_meta_and_event(tmp_path: Path) -> None:
    with runner.isolated_filesystem(temp_dir=tmp_path) as fs:
        runner.invoke(app, ["init"])
        result = runner.invoke(app, ["session", "start"])
        assert result.exit_code == 0
        meta = yaml.safe_load(Path(fs, "session", "session.meta.yaml").read_text())
        assert meta["session_id"]
        events = read_events(Path(fs, "events", "events.jsonl"))
        assert any(event["type"] == "session.started" for event in events)


def test_exec_dry_run_no_network(tmp_path: Path, monkeypatch) -> None:
    with runner.isolated_filesystem(temp_dir=tmp_path) as fs:
        runner.invoke(app, ["init"])
        runner.invoke(app, ["session", "start"])

        def fail_getaddrinfo(*args, **kwargs):
            raise AssertionError("network call attempted")

        monkeypatch.setattr("socket.getaddrinfo", fail_getaddrinfo)
        result = runner.invoke(app, ["exec", "net.dns.enumerate"])
        assert result.exit_code == 0
        events = read_events(Path(fs, "events", "events.jsonl"))
        assert any(event["type"] == "action.planned" for event in events)
        assert not any(event["type"] == "action.executed" for event in events)


def test_exec_refuses_policy(tmp_path: Path) -> None:
    with runner.isolated_filesystem(temp_dir=tmp_path) as fs:
        runner.invoke(app, ["init"])
        runner.invoke(app, ["session", "start"])
        engagement_path = Path(fs, "engagement.yaml")
        data = yaml.safe_load(engagement_path.read_text())
        data["policy"]["allowed_capabilities"] = []
        engagement_path.write_text(yaml.safe_dump(data, sort_keys=False))

        result = runner.invoke(app, ["exec", "net.dns.enumerate"])
        assert result.exit_code != 0
        events = read_events(Path(fs, "events", "events.jsonl"))
        assert any(event["type"] == "policy.denied" for event in events)


def test_report_generate_and_replay(tmp_path: Path) -> None:
    with runner.isolated_filesystem(temp_dir=tmp_path) as fs:
        runner.invoke(app, ["init"])
        runner.invoke(app, ["session", "start"])
        runner.invoke(app, ["exec", "core.scope.validate"])

        result = runner.invoke(app, ["report", "generate"])
        assert result.exit_code == 0
        report_md = Path(fs, "output", "report.md")
        report_json = Path(fs, "output", "report.json")
        assert report_md.exists()
        assert report_json.exists()
        before_md = report_md.read_text()
        before_json = report_json.read_text()

        replay_result = runner.invoke(app, ["replay"])
        assert replay_result.exit_code == 0
        assert report_md.read_text() == before_md
        assert report_json.read_text() == before_json


def test_playbook_plan_and_run(tmp_path: Path, monkeypatch) -> None:
    with runner.isolated_filesystem(temp_dir=tmp_path) as fs:
        runner.invoke(app, ["init"])
        runner.invoke(app, ["session", "start"])

        playbook_path = Path(fs, "playbook.yaml")
        playbook_path.write_text(
            """
playbook:
  id: "quick-recon"
  description: "Run baseline safe recon"
  inputs:
    targets: list
  steps:
    - id: validate
      run_plugin: core.scope.validate
    - id: dns
      run_plugin: net.dns.enumerate
    - id: report
      command: report.generate
"""
        )

        def fail_getaddrinfo(*args, **kwargs):
            raise AssertionError("network call attempted")

        monkeypatch.setattr("socket.getaddrinfo", fail_getaddrinfo)

        lint_result = runner.invoke(app, ["playbook", "lint", str(playbook_path)])
        assert lint_result.exit_code == 0

        plan_result = runner.invoke(app, ["playbook", "plan", str(playbook_path)])
        assert plan_result.exit_code == 0
        events = read_events(Path(fs, "events", "events.jsonl"))
        assert any(event["type"] == "playbook.step.started" for event in events)
        assert not Path(fs, "output", "report.md").exists()

        run_result = runner.invoke(app, ["playbook", "run", str(playbook_path)])
        assert run_result.exit_code == 0


def test_playbook_live_report_replay(tmp_path: Path) -> None:
    with runner.isolated_filesystem(temp_dir=tmp_path) as fs:
        runner.invoke(app, ["init"])
        runner.invoke(app, ["session", "start"])

        engagement_path = Path(fs, "engagement.yaml")
        data = yaml.safe_load(engagement_path.read_text())
        data["engagement"]["authorised"] = True
        engagement_path.write_text(yaml.safe_dump(data, sort_keys=False))

        playbook_path = Path(fs, "playbook-report.yaml")
        playbook_path.write_text(
            """
playbook:
  id: "report-only"
  steps:
    - id: validate
      run_plugin: core.scope.validate
    - id: report
      command: report.generate
"""
        )

        run_result = runner.invoke(app, ["playbook", "run", str(playbook_path), "--mode", "live"])
        assert run_result.exit_code == 0

        report_md = Path(fs, "output", "report.md")
        report_json = Path(fs, "output", "report.json")
        assert report_md.exists()
        assert report_json.exists()
        before_md = report_md.read_text()
        before_json = report_json.read_text()

        replay_result = runner.invoke(app, ["replay"])
        assert replay_result.exit_code == 0
        assert report_md.read_text() == before_md
        assert report_json.read_text() == before_json

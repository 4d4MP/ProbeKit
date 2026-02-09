from __future__ import annotations

from pathlib import Path
from typing import Any

from probekit.core.config import OutputConfig
from probekit.core.events import EventStore


def generate_reports(
    event_store: EventStore, output: OutputConfig, *, stop_at_last_report: bool = False
) -> dict[str, Path]:
    events = event_store.read_all()
    if stop_at_last_report:
        last_index = _last_report_index(events)
        if last_index is not None:
            events = events[:last_index]
    filtered_events = [event for event in events if event.get("type") != "report.generated"]
    findings = [event for event in filtered_events if event.get("type") == "finding"]
    output_dir = Path(output.directory)
    output_dir.mkdir(parents=True, exist_ok=True)

    written: dict[str, Path] = {}

    if "markdown" in output.formats:
        markdown_path = output_dir / output.markdown_filename
        markdown_path.write_text(_render_markdown(filtered_events, findings), encoding="utf-8")
        written["markdown"] = markdown_path

    if "json" in output.formats:
        json_path = output_dir / output.json_filename
        json_path.write_text(_render_json(filtered_events), encoding="utf-8")
        written["json"] = json_path

    return written


def _last_report_index(events: list[dict[str, Any]]) -> int | None:
    last_index = None
    for index, event in enumerate(events):
        if event.get("type") == "report.generated":
            last_index = index
    return last_index


def _render_markdown(events: list[dict[str, Any]], findings: list[dict[str, Any]]) -> str:
    lines = ["# ProbeKit Report", ""]
    lines.append(f"Total events: {len(events)}")
    lines.append(f"Total findings: {len(findings)}")
    lines.append("")
    lines.append("## Findings")
    if not findings:
        lines.append("No findings recorded.")
        return "\n".join(lines)

    lines.append("| Severity | Target | Evidence |")
    lines.append("| --- | --- | --- |")
    for finding in findings:
        data = finding.get("data", {})
        severity = data.get("severity", "unknown")
        target = data.get("target", "-")
        evidence = data.get("evidence", {})
        lines.append(f"| {severity} | {target} | {evidence} |")
    return "\n".join(lines)


def _render_json(events: list[dict[str, Any]]) -> str:
    import json

    payload = {"events": events}
    return json.dumps(payload, sort_keys=True, indent=2)

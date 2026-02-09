from __future__ import annotations


def run(ctx) -> None:
    events = ctx.event_store.read_all()
    plugins_run = {event.get("plugin") for event in events if event.get("type") == "plugin.started"}
    findings_count = sum(1 for event in events if event.get("type") == "finding")
    ctx.finding(
        "info",
        None,
        {
            "plugins_run": sorted([item for item in plugins_run if item]),
            "findings": findings_count,
            "mode": ctx.mode,
        },
    )

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any
import asyncio
import inspect

import yaml

from probekit.core.config import EngagementConfig, OutputConfig
from probekit.core.context import PluginContext
from probekit.core.events import Event, EventStore
from probekit.core.plugin import PluginError, discover_plugins, get_plugin_runner
from probekit.core.policy import PolicyError, PolicyEvaluator, ensure_live_authorized
from probekit.core.report import generate_reports
from probekit.primitives import DnsResolve, ExternalToolRun, HttpRequest, Primitive, PrimitiveExecutor, TcpConnect


class PlaybookError(RuntimeError):
    pass


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    run_plugin: str | None = None
    primitive: Primitive | None = None
    command: str | None = None


@dataclass(frozen=True)
class Playbook:
    playbook_id: str
    description: str | None
    inputs: dict[str, Any]
    steps: list[PlaybookStep]


def load_playbook(path: Path) -> Playbook:
    try:
        data = yaml.safe_load(path.read_text())
    except FileNotFoundError as exc:
        raise PlaybookError(f"Playbook not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise PlaybookError(f"Invalid playbook YAML: {exc}") from exc
    if not isinstance(data, dict) or "playbook" not in data:
        raise PlaybookError("Playbook must contain a playbook mapping")

    playbook = data["playbook"]
    if not isinstance(playbook, dict):
        raise PlaybookError("playbook section must be a mapping")

    playbook_id = playbook.get("id")
    if not isinstance(playbook_id, str) or not playbook_id.strip():
        raise PlaybookError("playbook.id must be a non-empty string")

    description = playbook.get("description")
    if description is not None and not isinstance(description, str):
        raise PlaybookError("playbook.description must be a string if provided")

    inputs = playbook.get("inputs", {})
    if inputs is None:
        inputs = {}
    if not isinstance(inputs, dict):
        raise PlaybookError("playbook.inputs must be a mapping")

    steps_data = playbook.get("steps")
    if not isinstance(steps_data, list) or not steps_data:
        raise PlaybookError("playbook.steps must be a non-empty list")

    steps: list[PlaybookStep] = []
    for item in steps_data:
        if not isinstance(item, dict):
            raise PlaybookError("each playbook step must be a mapping")
        step_id = item.get("id")
        if not isinstance(step_id, str) or not step_id.strip():
            raise PlaybookError("each step.id must be a non-empty string")
        run_plugin = item.get("run_plugin")
        command = item.get("command")
        primitive_spec = item.get("primitive")
        provided = [value for value in (run_plugin, command, primitive_spec) if value is not None]
        if len(provided) != 1:
            raise PlaybookError(f"step '{step_id}' must specify exactly one action")
        if run_plugin is not None and not isinstance(run_plugin, str):
            raise PlaybookError(f"step '{step_id}' run_plugin must be a string")
        if command is not None and not isinstance(command, str):
            raise PlaybookError(f"step '{step_id}' command must be a string")
        primitive = None
        if primitive_spec is not None:
            if not isinstance(primitive_spec, dict):
                raise PlaybookError(f"step '{step_id}' primitive must be a mapping")
            primitive = _primitive_from_spec(step_id, primitive_spec)
        steps.append(PlaybookStep(step_id=step_id, run_plugin=run_plugin, primitive=primitive, command=command))

    return Playbook(playbook_id=playbook_id, description=description, inputs=inputs, steps=steps)


def lint_playbook(path: Path) -> list[str]:
    try:
        load_playbook(path)
        return []
    except PlaybookError as exc:
        return [str(exc)]


def run_playbook(
    *,
    playbook: Playbook,
    engagement: EngagementConfig,
    output: OutputConfig,
    event_store: EventStore,
    session_id: str,
    mode: str,
) -> None:
    evaluator = PolicyEvaluator(engagement)
    _emit_event(
        event_store,
        session_id,
        None,
        "playbook.started",
        "info",
        "Playbook started",
        {"playbook_id": playbook.playbook_id, "mode": mode},
    )

    for step in playbook.steps:
        _emit_event(
            event_store,
            session_id,
            None,
            "playbook.step.started",
            "info",
            "Playbook step started",
            {"playbook_id": playbook.playbook_id, "step_id": step.step_id},
        )
        try:
            if step.run_plugin:
                _run_plugin_step(
                    step.run_plugin,
                    engagement,
                    output,
                    event_store,
                    session_id,
                    mode,
                    evaluator,
                )
            elif step.primitive:
                executor = PrimitiveExecutor(
                    mode=mode,
                    engagement=engagement,
                    event_store=event_store,
                    session_id=session_id,
                    actor=f"playbook.{playbook.playbook_id}",
                )
                executor.execute(step.primitive)
            elif step.command:
                _run_command_step(
                    step.command,
                    engagement,
                    output,
                    event_store,
                    session_id,
                    mode,
                )
            else:
                raise PlaybookError(f"step '{step.step_id}' has no action")
        except (PlaybookError, PolicyError, PluginError) as exc:
            _emit_event(
                event_store,
                session_id,
                None,
                "playbook.step.failed",
                "error",
                str(exc),
                {"playbook_id": playbook.playbook_id, "step_id": step.step_id},
            )
            raise
        _emit_event(
            event_store,
            session_id,
            None,
            "playbook.step.completed",
            "info",
            "Playbook step completed",
            {"playbook_id": playbook.playbook_id, "step_id": step.step_id},
        )

    _emit_event(
        event_store,
        session_id,
        None,
        "playbook.completed",
        "info",
        "Playbook completed",
        {"playbook_id": playbook.playbook_id},
    )


def _emit_event(
    event_store: EventStore,
    session_id: str,
    plugin: str | None,
    type: str,
    level: str,
    message: str,
    data: dict[str, Any],
) -> None:
    event_store.append(
        Event(
            ts=EventStore.now_ts(),
            session_id=session_id,
            type=type,
            plugin=plugin,
            level=level,
            message=message,
            data=data,
        )
    )


def _run_plugin_step(
    plugin_name: str,
    engagement: EngagementConfig,
    output: OutputConfig,
    event_store: EventStore,
    session_id: str,
    mode: str,
    evaluator: PolicyEvaluator,
) -> None:
    plugins = discover_plugins(Path("plugins"))
    if plugin_name not in plugins:
        raise PlaybookError(f"Plugin '{plugin_name}' not found")
    manifest = plugins[plugin_name]

    decision = evaluator.allow_plugin(manifest.risk, manifest.capabilities)
    if not decision.allowed:
        _emit_event(
            event_store,
            session_id,
            manifest.name,
            "policy.denied",
            "error",
            decision.reason or "Policy denied plugin",
            {"plugin": manifest.name, "reason": decision.reason},
        )
        raise PolicyError(decision.reason or "Policy denied plugin")

    if mode == "live":
        ensure_live_authorized(engagement)

    ctx = PluginContext(
        mode=mode,
        engagement=engagement,
        output=output,
        session_id=session_id,
        event_store=event_store,
        manifest=manifest,
    )

    ctx.emit_event("plugin.started", "info", "Plugin started", {"mode": mode, "playbook": True})
    runner = get_plugin_runner(manifest)
    if inspect.iscoroutinefunction(runner):
        asyncio.run(runner(ctx))
    else:
        runner(ctx)
    ctx.emit_event("plugin.completed", "info", "Plugin completed", {"playbook": True})


def _run_command_step(
    command: str,
    engagement: EngagementConfig,
    output: OutputConfig,
    event_store: EventStore,
    session_id: str,
    mode: str,
) -> None:
    if command != "report.generate":
        raise PlaybookError(f"Unsupported command '{command}'")
    if mode == "dry-run":
        _emit_event(
            event_store,
            session_id,
            None,
            "command.planned",
            "info",
            "Planned report generation",
            {"command": command},
        )
        return
    written = generate_reports(event_store, output)
    _emit_event(
        event_store,
        session_id,
        None,
        "report.generated",
        "info",
        "Report generated",
        {"command": command, "outputs": {key: str(path) for key, path in written.items()}},
    )


def _primitive_from_spec(step_id: str, spec: dict[str, Any]) -> Primitive:
    kind = spec.get("kind")
    if not isinstance(kind, str) or not kind.strip():
        raise PlaybookError(f"step '{step_id}' primitive.kind must be a string")
    if kind == "dns.resolve":
        target = spec.get("target")
        if not isinstance(target, str) or not target.strip():
            raise PlaybookError(f"step '{step_id}' dns.resolve requires target")
        record_types = spec.get("record_types", ["A", "AAAA"])
        if not isinstance(record_types, list) or not record_types:
            raise PlaybookError(f"step '{step_id}' dns.resolve record_types must be a list")
        return DnsResolve(target=target, record_types=record_types)
    if kind == "tcp.connect":
        host = spec.get("host")
        port = spec.get("port")
        if not isinstance(host, str) or not host.strip():
            raise PlaybookError(f"step '{step_id}' tcp.connect requires host")
        if not isinstance(port, int) or port <= 0:
            raise PlaybookError(f"step '{step_id}' tcp.connect requires port int")
        return TcpConnect(host=host, port=port)
    if kind == "http.request":
        url = spec.get("url")
        if not isinstance(url, str) or not url.strip():
            raise PlaybookError(f"step '{step_id}' http.request requires url")
        method = spec.get("method", "HEAD")
        if not isinstance(method, str) or not method.strip():
            raise PlaybookError(f"step '{step_id}' http.request requires method")
        follow_redirects = bool(spec.get("follow_redirects", False))
        return HttpRequest(url=url, method=method, follow_redirects=follow_redirects)
    if kind == "external.run":
        adapter_id = spec.get("adapter_id")
        if not isinstance(adapter_id, str) or not adapter_id.strip():
            raise PlaybookError(f"step '{step_id}' external.run requires adapter_id")
        args = spec.get("args", [])
        if not isinstance(args, list):
            raise PlaybookError(f"step '{step_id}' external.run args must be a list")
        targets = spec.get("targets", [])
        if not isinstance(targets, list) or not targets:
            raise PlaybookError(f"step '{step_id}' external.run targets must be a non-empty list")
        return ExternalToolRun(adapter_id=adapter_id, args=[str(item) for item in args], targets=targets)
    raise PlaybookError(f"step '{step_id}' primitive.kind '{kind}' is not supported")

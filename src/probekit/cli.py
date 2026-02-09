from __future__ import annotations

from pathlib import Path
import shutil
import asyncio
import inspect

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.traceback import install as install_rich_traceback

from probekit.core.config import ConfigError, load_engagement, load_output_config
from probekit.core.context import PluginContext
from probekit.core.events import Event, EventStore
from probekit.core.plugin import PluginError, discover_plugins, get_plugin_runner
from probekit.core.playbook import PlaybookError, lint_playbook, load_playbook, run_playbook
from probekit.core.policy import PolicyError, PolicyEvaluator, ensure_live_authorized
from probekit.core.report import generate_reports
from probekit.core.session import SessionError, load_session_meta, start_session

install_rich_traceback()

app = typer.Typer(help="ProbeKit: safe, policy-gated probing toolkit.")
session_app = typer.Typer(help="Session management.")
report_app = typer.Typer(help="Report generation.")
playbook_app = typer.Typer(help="Playbook workflow execution.")
app.add_typer(session_app, name="session")
app.add_typer(report_app, name="report")
app.add_typer(playbook_app, name="playbook")

console = Console()


@app.command("init")
def init_workspace(force: bool = typer.Option(False, "--force", help="Overwrite existing files")) -> None:
    """Initialize a new ProbeKit workspace in the current directory."""
    root = Path.cwd()
    template_root = Path(__file__).parent / "templates"

    if not template_root.exists():
        console.print("[red]Templates not found in package.[/red]")
        raise typer.Exit(code=1)

    for item in template_root.iterdir():
        dest = root / item.name
        if dest.exists() and not force:
            console.print(f"[red]Refusing to overwrite {dest}. Use --force to overwrite.[/red]")
            raise typer.Exit(code=1)

    for item in template_root.iterdir():
        dest = root / item.name
        if dest.exists() and force:
            if dest.is_dir():
                shutil.rmtree(dest)
            else:
                dest.unlink()
        if item.is_dir():
            shutil.copytree(item, dest)
        else:
            shutil.copy2(item, dest)

    console.print(Panel.fit("Workspace initialized", style="green"))


@session_app.command("start")
def session_start(
    engagement: Path = typer.Option("engagement.yaml", "--engagement", help="Engagement config"),
    output: Path = typer.Option("output_conf.yaml", "--output", help="Output config"),
) -> None:
    """Start a new session."""
    try:
        load_engagement(engagement)
        load_output_config(output)
    except ConfigError as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=1)

    event_store = EventStore(Path("events") / "events.jsonl")
    meta_path = Path("session") / "session.meta.yaml"
    meta = start_session(meta_path, event_store, engagement, output)

    console.print(
        Panel.fit(
            f"Session started\nID: {meta.session_id}",
            title="Session",
            style="green",
        )
    )


@app.command("exec")
@app.command("run")
def exec_plugin(
    plugin_name: str = typer.Argument(..., help="Plugin name"),
    mode: str = typer.Option("dry-run", "--mode", help="dry-run or live"),
) -> None:
    """Execute a plugin within the current session."""
    mode = mode.lower()
    if mode not in {"dry-run", "live"}:
        console.print("[red]Mode must be dry-run or live[/red]")
        raise typer.Exit(code=1)

    engagement_path = Path("engagement.yaml")
    output_path = Path("output_conf.yaml")
    try:
        engagement = load_engagement(engagement_path)
        output = load_output_config(output_path)
        session_meta = load_session_meta(Path("session") / "session.meta.yaml")
    except (ConfigError, SessionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    plugins = discover_plugins(Path("plugins"))
    if plugin_name not in plugins:
        console.print(f"[red]Plugin '{plugin_name}' not found[/red]")
        raise typer.Exit(code=1)

    manifest = plugins[plugin_name]
    evaluator = PolicyEvaluator(engagement)
    decision = evaluator.allow_plugin(manifest.risk, manifest.capabilities)
    if not decision.allowed:
        EventStore(Path("events") / "events.jsonl").append(
            Event(
                ts=EventStore.now_ts(),
                session_id=session_meta.session_id,
                type="policy.denied",
                plugin=manifest.name,
                level="error",
                message=decision.reason or "Policy denied plugin",
                data={"plugin": manifest.name, "reason": decision.reason},
            )
        )
        console.print(f"[red]Policy error:[/red] {decision.reason}")
        raise typer.Exit(code=1)
    if mode == "live":
        try:
            ensure_live_authorized(engagement)
        except PolicyError as exc:
            EventStore(Path("events") / "events.jsonl").append(
                Event(
                    ts=EventStore.now_ts(),
                    session_id=session_meta.session_id,
                    type="policy.denied",
                    plugin=manifest.name,
                    level="error",
                    message=str(exc),
                    data={"plugin": manifest.name, "reason": str(exc)},
                )
            )
            console.print(f"[red]Policy error:[/red] {exc}")
            raise typer.Exit(code=1)

    event_store = EventStore(Path("events") / "events.jsonl")
    ctx = PluginContext(
        mode=mode,
        engagement=engagement,
        output=output,
        session_id=session_meta.session_id,
        event_store=event_store,
        manifest=manifest,
    )

    ctx.emit_event("plugin.started", "info", "Plugin started", {"mode": mode})

    runner = get_plugin_runner(manifest)

    console.print(
        Panel.fit(
            f"Running {manifest.name}\nMode: {mode}",
            title="ProbeKit",
            style="yellow" if mode == "dry-run" else "green",
        )
    )

    try:
        if inspect.iscoroutinefunction(runner):
            asyncio.run(runner(ctx))
        else:
            runner(ctx)
    except PolicyError as exc:
        ctx.emit_event("policy.denied", "error", str(exc), {})
        console.print(f"[red]Policy error:[/red] {exc}")
        raise typer.Exit(code=1)
    except PluginError as exc:
        ctx.emit_event("error", "error", str(exc), {})
        console.print(f"[red]Plugin error:[/red] {exc}")
        raise typer.Exit(code=1)
    except Exception as exc:  # noqa: BLE001
        ctx.emit_event("error", "error", f"Unhandled error: {exc}", {})
        console.print(f"[red]Unhandled error:[/red] {exc}")
        raise typer.Exit(code=1)

    ctx.emit_event("plugin.completed", "info", "Plugin completed", {})

    events = event_store.read_all()
    findings = [event for event in events if event.get("type") == "finding" and event.get("plugin") == manifest.name]
    table = Table(title="Findings", show_lines=True)
    table.add_column("Severity")
    table.add_column("Target")
    table.add_column("Evidence")
    if not findings:
        table.add_row("-", "-", "No findings")
    else:
        for finding in findings:
            data = finding.get("data", {})
            table.add_row(
                str(data.get("severity")),
                str(data.get("target")),
                str(data.get("evidence")),
            )
    console.print(table)


@report_app.command("generate")
def report_generate() -> None:
    """Generate reports from events."""
    try:
        output = load_output_config(Path("output_conf.yaml"))
        session_meta = load_session_meta(Path("session") / "session.meta.yaml")
    except (ConfigError, SessionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    event_store = EventStore(Path("events") / "events.jsonl")

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as progress:
        task = progress.add_task("Generating report", total=None)
        written = generate_reports(event_store, output)
        progress.update(task, completed=1)

    event_store.append(
        Event(
            ts=EventStore.now_ts(),
            session_id=session_meta.session_id,
            type="report.generated",
            plugin=None,
            level="info",
            message="Report generated",
            data={"outputs": {key: str(path) for key, path in written.items()}},
        )
    )

    console.print(Panel.fit("Report generated", style="green"))


@app.command("replay")
def replay() -> None:
    """Replay events to regenerate reports deterministically."""
    try:
        output = load_output_config(Path("output_conf.yaml"))
        load_session_meta(Path("session") / "session.meta.yaml")
    except (ConfigError, SessionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    event_store = EventStore(Path("events") / "events.jsonl")
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console) as progress:
        task = progress.add_task("Replaying events", total=None)
        generate_reports(event_store, output, stop_at_last_report=True)
        progress.update(task, completed=1)

    console.print(Panel.fit("Replay complete (reports regenerated)", style="cyan"))


@playbook_app.command("lint")
def playbook_lint(path: Path = typer.Argument(..., help="Playbook path")) -> None:
    """Lint a playbook file."""
    errors = lint_playbook(path)
    if errors:
        console.print("[red]Playbook lint failed:[/red]")
        for error in errors:
            console.print(f"[red]- {error}[/red]")
        raise typer.Exit(code=1)
    console.print(Panel.fit("Playbook lint passed", style="green"))


@playbook_app.command("plan")
def playbook_plan(path: Path = typer.Argument(..., help="Playbook path")) -> None:
    """Plan a playbook (dry-run)."""
    _run_playbook(path, mode="dry-run", title="Playbook plan")


@playbook_app.command("run")
def playbook_run(
    path: Path = typer.Argument(..., help="Playbook path"),
    mode: str = typer.Option("dry-run", "--mode", help="dry-run or live"),
) -> None:
    """Run a playbook."""
    _run_playbook(path, mode=mode, title="Playbook run")


def _run_playbook(path: Path, mode: str, title: str) -> None:
    mode = mode.lower()
    if mode not in {"dry-run", "live"}:
        console.print("[red]Mode must be dry-run or live[/red]")
        raise typer.Exit(code=1)

    engagement_path = Path("engagement.yaml")
    output_path = Path("output_conf.yaml")
    try:
        engagement = load_engagement(engagement_path)
        output = load_output_config(output_path)
        session_meta = load_session_meta(Path("session") / "session.meta.yaml")
        playbook = load_playbook(path)
    except (ConfigError, SessionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Playbook error:[/red] {exc}")
        raise typer.Exit(code=1)

    event_store = EventStore(Path("events") / "events.jsonl")

    console.print(
        Panel.fit(
            f"{title}\nPlaybook: {playbook.playbook_id}\nMode: {mode}",
            title="ProbeKit",
            style="yellow" if mode == "dry-run" else "green",
        )
    )
    try:
        run_playbook(
            playbook=playbook,
            engagement=engagement,
            output=output,
            event_store=event_store,
            session_id=session_meta.session_id,
            mode=mode,
        )
    except (PlaybookError, PolicyError, PluginError) as exc:
        console.print(f"[red]Playbook error:[/red] {exc}")
        raise typer.Exit(code=1)

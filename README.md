# ProbeKit

ProbeKit is a **safe, policy-gated probing toolkit** for *authorised security testing only*. It is designed for deterministic, event-sourced workflows and explicitly avoids exploitation, credential guessing, brute force, stealth, persistence, or any guidance for attacks.

## What ProbeKit is
- A **session-centric** CLI for running **non-destructive** probes.
- A **policy-gated** orchestrator that enforces scope, risks, and capabilities.
- A **deterministic** event-sourced system with replayable reports.

## What ProbeKit is NOT
- An exploitation framework.
- A vulnerability scanner that runs arbitrary attack payloads.
- A tool for scanning outside an explicitly declared scope.

## Install
```bash
pip install -e .
# or
pip install probekit
```

## Quickstart
```bash
mkdir engagement && cd engagement
probekit init
probekit session start
probekit exec core.scope.validate
probekit exec net.dns.enumerate
probekit exec web.fingerprint
probekit exec net.tcp.connectivity --mode live
probekit playbook plan playbooks/quick-recon.yaml
probekit playbook run playbooks/quick-recon.yaml --mode dry-run
probekit report generate
probekit replay
```

## Workspace layout
`probekit init` scaffolds the following:
```
.
├─ engagement.yaml
├─ output_conf.yaml
├─ plugins/
│  ├─ core.scope.validate/
│  │  ├─ plugin.yaml
│  │  └─ run.py
│  ├─ net.dns.enumerate/
│  ├─ web.fingerprint/
│  ├─ net.tcp.connectivity/
│  └─ report.summary/
├─ playbooks/
│  └─ quick-recon.yaml
├─ profiles/
│  ├─ safe-default.yaml
│  └─ lab-active.yaml
├─ session/
│  └─ session.meta.yaml
└─ events/
   └─ events.jsonl
```

## engagement.yaml
`scope` is a list of domain names, IPs, or IP ranges (CIDR for IPv4/IPv6).
```yaml
engagement:
  id: "eng-001"
  client: "Example Client"
  authorised: false
  notes: "Authorised security testing only."

scope:
  - "example.com"
  - "2001:db8::/32"

policy:
  allowed_risks:
    - "passive"
    - "active"
  allowed_capabilities:
    - "dns-query"
    - "http-read"
    - "tcp-connect"
    - "external-tool"
  tcp_connect_ports:
    - 80
    - 443
    - "8000-8005"
  udp_connect_ports:
    - 53
  limits:
    max_concurrent_actions: 10
    timeout_seconds: 3.0
    # max_actions_per_session: 100
  confirmations:
    require_for: []
```

### Policy gates
- **Risk** must be allowed (`passive`, `active`, `intrusive`).
- **Capability** must be allowed (`dns-query`, `http-read`, `tcp-connect`, `external-tool`).
- **Live mode** requires `engagement.authorised = true`.
- Port lists accept single ports or ranges like `"8000-8005"` for both TCP and UDP.
- `policy.limits` enforces concurrency/timeouts and optional per-session action caps.
- `policy.confirmations.require_for` blocks primitives tagged with confirmation classes until explicitly confirmed.
- **Dry-run** is default and never performs network operations.

## Typed primitives
ProbeKit models safe, auditable primitives (`DnsResolve`, `TcpConnect`, `HttpRequest`, `ExternalToolRun`).
Primitives carry risk/capability/noise metadata, are validated against scope and policy, and emit
`action.planned`/`action.executed` events for deterministic replay.

## Playbooks
Playbooks are declarative YAML files that compose plugins, safe primitives, and built-in commands.

```yaml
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
    - id: webfp
      run_plugin: web.fingerprint
    - id: report
      command: report.generate
```

Commands:
- `probekit playbook lint <path>`
- `probekit playbook plan <path>` (dry-run)
- `probekit playbook run <path> [--mode dry-run|live]`

Playbooks are intentionally v1-simple: no loops, no branching, and only a small built-in command set.

## Adapters
Adapters integrate external tools in a controlled, logged way. They are optional, must declare capabilities/risk,
and capture sanitized commands plus output hashes for auditability. Tests must mock subprocess calls.

To add an adapter:
1. Implement `Adapter` in `src/probekit/adapters/`.
2. Register it in `probekit.adapters`.
3. Use the `ExternalToolRun` primitive or a plugin wrapper.

## output_conf.yaml
```yaml
output:
  directory: "output"
  formats:
    - "markdown"
    - "json"
  markdown:
    filename: "report.md"
  json:
    filename: "report.json"
```

## Event log and replay
All actions, findings, and errors are appended to `events/events.jsonl` as JSONL events. Reports are generated deterministically from these events. `probekit replay` regenerates reports without re-running plugins.

## Profile templates
`probekit init` includes `profiles/` with template policy settings (`safe-default`, `lab-active`). Copy values into
`engagement.yaml` rather than using them directly.

## Plugin authoring guide
Each plugin lives under `plugins/<plugin_dir>/` and must include:

### plugin.yaml
```yaml
name: "web.fingerprint"
version: "0.1.0"
description: "Collect HTTP fingerprint information."
risk: "active"
capabilities:
  - "http-read"
entrypoint: "run.py:run"
signing:
  signed_by: null
  signature: null
```

### run.py
```python
from probekit.primitives import HttpRequest


def run(ctx):
    primitive = HttpRequest(url="https://example.com", method="HEAD", follow_redirects=False)
    result = ctx.execute(primitive)
    ctx.finding("info", "example.com", {"status": result.data.get("status_code")})
```

`ctx.execute(primitive)` enforces policy and scope. In dry-run it logs a planned action without network calls.

## Troubleshooting
- **Policy refusal**: Ensure `allowed_risks` and `allowed_capabilities` include the plugin's requirements, and `authorised=true` for live mode.
- **Missing session**: Run `probekit session start` before executing plugins.
- **Invalid config**: Validate YAML structure and required fields.

## Definition of Done
- `pip install -e .` installs and `probekit --help` works.
- `probekit init` scaffolds the workspace as specified.
- Session start, exec (dry-run + live restrictions), report generation, and replay all work.
- All tests pass.
- README matches actual behaviour.

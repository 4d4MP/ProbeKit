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
  tcp_connect_ports:
    - 80
    - 443
    - "8000-8005"
  udp_connect_ports:
    - 53
  max_concurrency: 10
  timeout_seconds: 3.0
```

### Policy gates
- **Risk** must be allowed (`passive`, `active`, `intrusive`).
- **Capability** must be allowed (`dns-query`, `http-read`, `tcp-connect`).
- **Live mode** requires `engagement.authorised = true`.
- Port lists accept single ports or ranges like `"8000-8005"` for both TCP and UDP.
- **Dry-run** is default and never performs network operations.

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

## Plugin authoring guide
Each plugin lives under `plugins/<plugin_dir>/` and must include:

### plugin.yaml
```yaml
name: "web.fingerprint"
version: "0.1.0"
description: "Collect HTTP fingerprint information."
risk: "passive"
capabilities:
  - "http-read"
entrypoint: "run.py:run"
signing:
  signed_by: null
  signature: null
```

### run.py
```python
from probekit.core.payloads import HttpRequestPayload


def run(ctx):
    payload = HttpRequestPayload(
        kind="http.request",
        capability="http-read",
        risk="passive",
        target="example.com",
        url="https://example.com",
    )
    result = ctx.execute(payload)
    ctx.finding("info", "example.com", {"status": result.data.get("status_code")})
```

`ctx.execute(payload)` enforces policy and scope. In dry-run it logs a planned action without network calls.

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

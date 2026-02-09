from __future__ import annotations

from probekit.core.payloads import DnsResolvePayload


def run(ctx) -> None:
    for target in ctx.engagement.targets:
        payload = DnsResolvePayload(
            kind="dns.resolve",
            capability="dns-query",
            risk="passive",
            target=target,
        )
        result = ctx.execute(payload)
        ctx.finding(
            "info",
            target,
            {
                "records": result.data.get("records"),
                "status": result.status,
            },
        )

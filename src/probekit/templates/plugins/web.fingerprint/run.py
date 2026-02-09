from __future__ import annotations

from probekit.core.payloads import HttpRequestPayload


HEADER_ALLOWLIST = {"server", "x-powered-by", "content-type"}


def run(ctx) -> None:
    for target in ctx.engagement.targets:
        url = f"https://{target}"
        payload = HttpRequestPayload(
            kind="http.request",
            capability="http-read",
            risk="passive",
            target=target,
            url=url,
            method="HEAD",
            follow_redirects=False,
        )
        result = ctx.execute(payload)
        headers = result.data.get("headers", {})
        filtered = {key: value for key, value in headers.items() if key.lower() in HEADER_ALLOWLIST}
        ctx.finding(
            "info",
            target,
            {
                "status": result.data.get("status_code"),
                "headers": filtered,
                "url": result.data.get("url"),
                "status_flag": result.status,
            },
        )

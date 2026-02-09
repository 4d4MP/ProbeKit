from __future__ import annotations

from probekit.primitives import HttpRequest


HEADER_ALLOWLIST = {"server", "x-powered-by", "content-type"}


def run(ctx) -> None:
    for target in ctx.engagement.targets:
        url = f"https://{target}"
        primitive = HttpRequest(url=url, method="HEAD", follow_redirects=False)
        result = ctx.execute(primitive)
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

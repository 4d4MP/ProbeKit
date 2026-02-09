from __future__ import annotations

import asyncio

from probekit.primitives import TcpConnect


async def run(ctx) -> None:
    sem = asyncio.Semaphore(ctx.engagement.policy.limits.max_concurrent_actions)
    ports = ctx.engagement.policy.tcp_connect_ports

    async def check(target: str, port: int) -> None:
        async with sem:
            primitive = TcpConnect(host=target, port=port)
            result = await asyncio.to_thread(ctx.execute, primitive)
            severity = "info" if result.data.get("reachable") else "low"
            ctx.finding(
                severity,
                target,
                {
                    "port": port,
                    "reachable": result.data.get("reachable"),
                    "status": result.status,
                },
            )

    tasks = [check(target, port) for target in ctx.engagement.targets for port in ports]
    await asyncio.gather(*tasks)

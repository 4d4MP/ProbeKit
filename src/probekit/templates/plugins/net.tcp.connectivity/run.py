from __future__ import annotations

import asyncio

from probekit.core.payloads import TcpConnectPayload


async def run(ctx) -> None:
    sem = asyncio.Semaphore(ctx.engagement.policy.max_concurrency)
    ports = ctx.engagement.policy.tcp_connect_ports

    async def check(target: str, port: int) -> None:
        async with sem:
            payload = TcpConnectPayload(
                kind="tcp.connect",
                capability="tcp-connect",
                risk="active",
                target=target,
                host=target,
                port=port,
            )
            result = await asyncio.to_thread(ctx.execute, payload)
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

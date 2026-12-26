"""Runnable protected action using signed identity, task, provenance, and policy."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import create_demo


async def main():
    with TemporaryDirectory(prefix="contextguard-example-") as folder:
        guard, request, _, _ = await create_demo(
            database=Path(folder) / "contextguard.db"
        )
        result = await guard.execute(
            request=request,
            executor=lambda action: f"read {action.resource}",
        )
        print(result.decision.status.value, result.execution_status.value, result.value)
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())

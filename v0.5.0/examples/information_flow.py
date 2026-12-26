"""Confidential data sent to an untrusted destination is denied."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import create_demo


async def main():
    with TemporaryDirectory(prefix="contextguard-flow-") as folder:
        guard, request, _, _ = await create_demo(
            database=Path(folder) / "flow.db",
            action_type="send",
            resource="message",
            destination="external-mail",
            classification="CONFIDENTIAL",
        )
        decision = await guard.authorize(request)
        print(decision.status.value, ",".join(decision.reason_codes))
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())

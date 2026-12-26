"""Create and resolve a signed provenance record."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import create_demo


async def main():
    with TemporaryDirectory(prefix="contextguard-provenance-") as folder:
        guard, request, _, _ = await create_demo(
            database=Path(folder) / "provenance.db"
        )
        level, records = await guard.provenance_service.resolve(
            request.provenance.provenance_ids
        )
        print(level.name, "lineage_records", len(records))
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())

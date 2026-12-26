"""Issue a signed Ed25519 credential and execute with a signed request proof."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import create_demo


async def main():
    with TemporaryDirectory(prefix="contextguard-identity-") as folder:
        guard, request, _issuer_key, _agent_key = await create_demo(
            database=Path(folder) / "identity.db"
        )
        print("credential_id", request.agent.credential_id)
        print("request_signature_present", bool(request.agent_signature))
        print("verified", (await guard.authorize(request)).status.value)
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())

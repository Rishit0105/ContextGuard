"""Demonstrate deterministic deny-overrides policy behavior."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import create_demo

from contextguard import Policy, PolicyConditions, PolicyEffect


async def main():
    with TemporaryDirectory(prefix="contextguard-policy-") as folder:
        guard, request, _, _ = await create_demo(database=Path(folder) / "policy.db")
        await guard.register_policy(
            Policy(
                policy_id="deny-document",
                policy_version="2",
                description="Explicit deny overrides the example allow",
                conditions=PolicyConditions(
                    resources=frozenset({request.action.resource})
                ),
                decision=PolicyEffect.DENY,
            )
        )
        decision = await guard.authorize(request)
        print(decision.status.value, ",".join(decision.reason_codes))
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())

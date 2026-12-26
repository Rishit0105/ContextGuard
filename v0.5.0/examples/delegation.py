"""Authorize a principal-to-agent delegation with explicit bounded scopes."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import create_demo

from contextguard import Delegation, sign_delegation, sign_request


async def main():
    with TemporaryDirectory(prefix="contextguard-delegation-") as folder:
        guard, request, issuer_key, agent_key = await create_demo(
            database=Path(folder) / "delegation.db"
        )
        now = datetime.now(UTC)
        delegation = sign_delegation(
            Delegation(
                delegation_id="example-delegation",
                delegator_id=request.principal.principal_id,
                delegatee_id=request.agent.agent_id,
                capabilities=frozenset({request.action.action_type}),
                resource_scope=frozenset({request.action.resource}),
                task_scope=frozenset({request.task.task_type}),
                issued_at=now,
                expires_at=now + timedelta(minutes=10),
                issuer_id="example-issuer",
            ),
            issuer_key,
        )
        await guard.register_delegation(delegation)
        data = request.model_dump(
            mode="python", exclude={"request_integrity_hash", "agent_signature"}
        )
        data["delegation"] = delegation
        delegated = sign_request(type(request).model_validate(data), agent_key)
        print((await guard.authorize(delegated)).status.value)
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())

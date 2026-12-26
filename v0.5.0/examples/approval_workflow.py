"""Run a signed approval through review, verification, and atomic consumption."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import create_demo

from contextguard import AuthorizationRequest, sign_request


async def main():
    with TemporaryDirectory(prefix="contextguard-approval-") as folder:
        guard, request, issuer_key, agent_key = await create_demo(
            database=Path(folder) / "approval.db", approval_required=True
        )
        print("initial", (await guard.authorize(request)).status.value)
        approval = await guard.approval_service.issue(
            request,
            policy_version="1",
            issuer_id="example-issuer",
            issuer_key=issuer_key,
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
        )
        data = request.model_dump(
            mode="python", exclude={"request_integrity_hash", "agent_signature"}
        )
        data["approval_reference"] = approval.approval_id
        approved = sign_request(AuthorizationRequest.model_validate(data), agent_key)
        result = await guard.execute(
            request=approved, executor=lambda action: "approved"
        )
        print(result.decision.status.value, result.execution_status.value, result.value)
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())

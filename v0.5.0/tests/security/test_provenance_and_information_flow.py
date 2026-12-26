from datetime import UTC, datetime

import pytest

from contextguard import Classification
from contextguard.core.decision import AuthorizationStatus
from contextguard.provenance.service import ProvenanceError
from tests.helpers import production_contextguard


@pytest.mark.asyncio
async def test_confidential_lineage_to_external_destination_is_denied(tmp_path):
    guard, item, *_ = await production_contextguard(
        tmp_path / "flow.db",
        action_type="send",
        resource="message",
        destination="external-mail",
        classification=Classification.CONFIDENTIAL,
    )
    result = await guard.authorize(item)
    assert result.status == AuthorizationStatus.DENY
    assert "confidential_data_to_untrusted_destination" in result.reason_codes
    await guard.close()


@pytest.mark.asyncio
async def test_trusted_destination_can_be_policy_controlled(tmp_path):
    guard, item, *_ = await production_contextguard(
        tmp_path / "protected.db",
        action_type="send",
        resource="message",
        destination="vault",
        classification=Classification.CONFIDENTIAL,
    )
    evaluator = next(e for e in guard.engine.evaluators if e.name == "information_flow")
    evaluator.protected_destinations = frozenset({"vault"})
    result = await evaluator.evaluate(item)
    assert result.status == AuthorizationStatus.ALLOW
    await guard.close()


@pytest.mark.asyncio
async def test_provenance_signature_tampering_fails_closed(tmp_path):
    guard, item, *_, record = await production_contextguard(tmp_path / "tampered.db")
    await guard.register_provenance(record.model_copy(update={"signature": "tampered"}))
    result = await guard.authorize(item)
    assert result.status in {AuthorizationStatus.DENY, AuthorizationStatus.ERROR}
    assert result.status != AuthorizationStatus.ALLOW
    await guard.close()


@pytest.mark.asyncio
async def test_missing_parent_and_cycle_are_rejected(tmp_path):
    guard, _, issuer_key, *_ = await production_contextguard(tmp_path / "lineage.db")
    now = datetime.now(UTC)
    missing = guard.provenance_service.create_record(
        source_type="test",
        source_id="child",
        classification=Classification.INTERNAL,
        parent_ids=("missing",),
        transformation="combine",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="child",
        created_at=now,
    )
    await guard.register_provenance(missing)
    with pytest.raises(ProvenanceError, match="provenance_parent_missing"):
        await guard.provenance_service.resolve(frozenset({"child"}))
    # Persist a pair that refers to each other through valid signed records.
    first = guard.provenance_service.create_record(
        source_type="test",
        source_id="one",
        classification=Classification.PUBLIC,
        parent_ids=("two",),
        transformation="join",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="one",
        created_at=now,
    )
    second = guard.provenance_service.create_record(
        source_type="test",
        source_id="two",
        classification=Classification.PUBLIC,
        parent_ids=("one",),
        transformation="join",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="two",
        created_at=now,
    )
    await guard.register_provenance(first)
    await guard.register_provenance(second)
    with pytest.raises(ProvenanceError, match="provenance_cycle"):
        await guard.provenance_service.resolve(frozenset({"one"}))
    await guard.close()


@pytest.mark.asyncio
async def test_classification_downgrade_requires_trusted_declassification(tmp_path):
    guard, _, issuer_key, *_ = await production_contextguard(tmp_path / "downgrade.db")
    now = datetime.now(UTC)
    parent = guard.provenance_service.create_record(
        source_type="test",
        source_id="secret",
        classification=Classification.CONFIDENTIAL,
        parent_ids=(),
        transformation="source",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="secret",
        created_at=now,
    )
    child = guard.provenance_service.create_record(
        source_type="test",
        source_id="derived",
        classification=Classification.PUBLIC,
        parent_ids=("secret",),
        transformation="redact",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="derived",
        created_at=now,
    )
    await guard.register_provenance(parent)
    await guard.register_provenance(child)
    with pytest.raises(ProvenanceError, match="classification_downgrade"):
        await guard.provenance_service.resolve(frozenset({"derived"}))
    await guard.close()

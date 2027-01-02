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


@pytest.mark.asyncio
async def test_missing_unknown_untrusted_and_substituted_provenance_rejected(tmp_path):
    import sqlite3

    from contextguard import IssuerRecord, ProvenanceContext, sign_request
    from contextguard.core.request import AuthorizationRequest
    from contextguard.identity.crypto import new_signing_key, public_key_b64

    guard, item, issuer_key, agent_key, record = await production_contextguard(
        tmp_path / "prov-sub.db"
    )
    # Missing provenance when required
    empty_data = item.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    empty_data["provenance"] = ProvenanceContext(provenance_ids=frozenset())
    missing_decision = await guard.authorize(
        sign_request(AuthorizationRequest.model_validate(empty_data), agent_key)
    )
    assert missing_decision.status == AuthorizationStatus.DENY
    assert "provenance_required" in missing_decision.reason_codes

    # Unknown provenance id
    with pytest.raises(ProvenanceError, match="provenance_parent_missing"):
        await guard.provenance_service.resolve(frozenset({"unknown-id"}))

    # Untrusted provenance issuer
    other_key = new_signing_key()
    await guard.repository.put_issuer(
        IssuerRecord(
            issuer_id="untrusted-issuer",
            public_key=public_key_b64(other_key),
            trusted=False,
        )
    )
    untrusted_rec = guard.provenance_service.create_record(
        source_type="test",
        source_id="src",
        classification=Classification.PUBLIC,
        parent_ids=(),
        transformation="source",
        issuer_id="untrusted-issuer",
        issuer_key=other_key,
        provenance_id="untrusted-prov",
    )
    await guard.register_provenance(untrusted_rec)
    with pytest.raises(ProvenanceError, match="provenance_issuer_untrusted"):
        await guard.provenance_service.resolve(frozenset({"untrusted-prov"}))

    # Record substitution: valid signed record stored under wrong row id
    substitute = guard.provenance_service.create_record(
        source_type="test",
        source_id="substitute",
        classification=Classification.PUBLIC,
        parent_ids=(),
        transformation="source",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="different-id",
    )
    with sqlite3.connect(guard.repository.path) as db:
        db.execute(
            "UPDATE provenance SET payload=? WHERE id=?",
            (substitute.model_dump_json(), record.provenance_id),
        )
    with pytest.raises(ProvenanceError, match="provenance_record_substitution"):
        await guard.provenance_service.resolve(frozenset({record.provenance_id}))
    await guard.close()


@pytest.mark.asyncio
async def test_authorized_declassification_requires_trusted_declassifier(tmp_path):
    guard, _, issuer_key, *_ = await production_contextguard(tmp_path / "declass.db")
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
        source_id="redacted",
        classification=Classification.PUBLIC,
        parent_ids=("secret",),
        transformation="redact",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="redacted",
        declassification_authorized=True,
        created_at=now,
    )
    await guard.register_provenance(parent)
    await guard.register_provenance(child)
    # Without trusted_declassifiers membership, downgrade is rejected
    with pytest.raises(ProvenanceError, match="classification_downgrade"):
        await guard.provenance_service.resolve(frozenset({"redacted"}))
    # With trusted_declassifiers membership, downgrade succeeds
    guard.provenance_service.trusted_declassifiers = frozenset({"issuer"})
    classification, _ = await guard.provenance_service.resolve(frozenset({"redacted"}))
    assert classification == Classification.PUBLIC
    await guard.close()

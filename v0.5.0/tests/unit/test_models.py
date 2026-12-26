import unicodedata

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from contextguard import ActionRequest
from tests.helpers import request


def test_models_frozen_and_hashes_cover_fields():
    item = request()
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        item.request_id = "changed"
    changed = item.model_copy(
        update={"action": item.action.model_copy(update={"resource": "other"})}
    )
    assert not changed.integrity_valid()
    assert not item.action.model_copy(update={"resource": "other"}).fingerprint_valid()


@given(st.text(min_size=1))
def test_integrity_is_deterministic_for_action_resource(resource):
    assume(unicodedata.is_normalized("NFC", resource))
    a = ActionRequest(
        action_id="a",
        action_type="read",
        resource=resource,
        parameters={"z": 1, "a": 2},
    )
    b = ActionRequest(
        action_id="a",
        action_type="read",
        resource=resource,
        parameters={"a": 2, "z": 1},
    )
    assert a.action_fingerprint == b.action_fingerprint

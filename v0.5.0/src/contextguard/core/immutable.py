"""Small immutable JSON containers used by security-critical request models."""

from __future__ import annotations

import math
import unicodedata


class FrozenDict(dict[str, object]):
    """A JSON-compatible dictionary that rejects mutation after construction."""

    def _immutable(self, *args: object, **kwargs: object) -> None:
        raise TypeError("security_model_is_immutable")

    __setitem__ = _immutable  # type: ignore[assignment]
    __delitem__ = _immutable  # type: ignore[assignment]
    clear = _immutable  # type: ignore[assignment]
    pop = _immutable  # type: ignore[assignment]
    popitem = _immutable  # type: ignore[assignment]
    setdefault = _immutable  # type: ignore[assignment]
    update = _immutable  # type: ignore[assignment]
    __ior__ = _immutable  # type: ignore[assignment]


type FrozenJSON = (
    str | int | float | bool | None | tuple["FrozenJSON", ...] | FrozenDict
)


def freeze_json(value: object) -> FrozenJSON:
    """Validate and recursively freeze a JSON value, rejecting ambiguous numbers."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        if unicodedata.normalize("NFC", value) != value:
            raise ValueError("non_canonical_unicode")
        return value
    if isinstance(value, int):
        if abs(value) > (2**53 - 1):
            raise ValueError("integer_out_of_canonical_range")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non_finite_json_number")
        if value == 0 and math.copysign(1.0, value) < 0:
            raise ValueError("negative_zero_not_supported")
        return value
    if isinstance(value, (list, tuple)):
        return tuple(freeze_json(item) for item in value)
    if isinstance(value, dict):
        frozen: FrozenDict = FrozenDict()
        # dict.__setitem__ deliberately bypasses the public mutation guard here.
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("json_object_keys_must_be_strings")
            dict.__setitem__(frozen, key, freeze_json(item))
        return frozen
    raise ValueError(f"unsupported_json_value:{type(value).__name__}")

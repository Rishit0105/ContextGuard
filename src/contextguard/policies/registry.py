"""Atomic immutable policy-set lifecycle management."""
from __future__ import annotations

from threading import RLock

from .models import PolicySet


class PolicyRegistry:
    def __init__(self, initial: PolicySet) -> None:
        self._lock = RLock()
        self._history: dict[int, PolicySet] = {initial.version: initial.model_copy(deep=True)}
        self._active_version: int | None = initial.version

    @property
    def active(self) -> PolicySet:
        with self._lock:
            if self._active_version is None:
                raise PermissionError("policy_set_inactive")
            return self._history[self._active_version]

    @property
    def history(self) -> tuple[PolicySet, ...]:
        with self._lock:
            return tuple(self._history[key] for key in sorted(self._history))

    def activate(self, policy_set: PolicySet) -> PolicySet:
        snapshot = policy_set.model_copy(deep=True)
        with self._lock:
            if snapshot.version in self._history:
                raise ValueError("policy_version_already_registered")
            self._history[snapshot.version] = snapshot
            self._active_version = snapshot.version
            return snapshot

    def deactivate(self) -> None:
        with self._lock:
            self._active_version = None

    def rollback(self, version: int) -> PolicySet:
        with self._lock:
            if version not in self._history:
                raise ValueError("unknown_policy_version")
            self._active_version = version
            return self._history[version]

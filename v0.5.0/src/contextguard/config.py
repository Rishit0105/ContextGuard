"""Strict, fail-closed YAML configuration for the public SDK."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .yamlutil import safe_load_unique


class IdentityConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    enabled: Literal[True] = True
    algorithm: Literal["Ed25519"] = "Ed25519"
    require_signed_credentials: Literal[True] = True


class AuthorizationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    default_decision: Literal["DENY"] = "DENY"
    deny_overrides_allow: Literal[True] = True


class StorageConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    backend: Literal["sqlite"] = "sqlite"
    path: str = "./contextguard.db"


class ProvenanceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    require_trusted_sources: bool = True
    verify_lineage: Literal[True] = True


class InformationFlowConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    enforce_classification: Literal[True] = True
    protected_destinations: frozenset[str] = frozenset()


class ApprovalConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    enabled: Literal[True] = True
    replay_protection: Literal[True] = True


class AuditConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    enabled: bool = True
    redact_secrets: bool = True


class MCPConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    enabled: bool = True


class IntegrationsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    mcp: MCPConfig = Field(default_factory=MCPConfig)


class ContextGuardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    # Accept v0.5 configuration during the v0.6 upgrade while making newly
    # generated/default configurations identify the current schema generation.
    version: Literal["0.5", "0.6"] = "0.6"
    identity: IdentityConfig = Field(default_factory=IdentityConfig)
    authorization: AuthorizationConfig = Field(default_factory=AuthorizationConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    provenance: ProvenanceConfig = Field(default_factory=ProvenanceConfig)
    information_flow: InformationFlowConfig = Field(
        default_factory=InformationFlowConfig
    )
    approvals: ApprovalConfig = Field(default_factory=ApprovalConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    integrations: IntegrationsConfig = Field(default_factory=IntegrationsConfig)

    @classmethod
    def from_file(cls, path: str | Path) -> ContextGuardConfig:
        try:
            data = safe_load_unique(Path(path).read_text(encoding="utf-8"))
            if not isinstance(data, dict) or set(data) != {"contextguard"}:
                raise ValueError("config_must_have_contextguard_root")
            config = cls.model_validate(data["contextguard"])
        except (OSError, yaml.YAMLError, ValidationError, ValueError) as exc:
            raise ValueError("invalid_contextguard_configuration") from exc
        override = os.getenv("CONTEXTGUARD_STORAGE_PATH")
        if override:
            config = config.model_copy(
                update={"storage": config.storage.model_copy(update={"path": override})}
            )
        return config

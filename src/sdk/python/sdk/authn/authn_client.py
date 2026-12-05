"""Unified authentication entry point."""
from __future__ import annotations

from .workload_identity_client import WorkloadIdentityClient


class AuthnClient:
    """Own authentication features for one configured identity."""

    def __init__(self, workload_identity: WorkloadIdentityClient):
        self.workload_identity = workload_identity

    @classmethod
    def from_env(cls) -> AuthnClient:
        return cls(WorkloadIdentityClient.from_env())

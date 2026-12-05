"""Stateless authentication factories."""
from __future__ import annotations

from .workloadidentity import WorkloadIdentityClient


class AuthguardAuthnClient:
    """Reuse returned feature clients, which own their identity and token cache."""

    def __new__(cls):
        raise TypeError("AuthguardAuthnClient is a static factory")

    @staticmethod
    def from_env() -> WorkloadIdentityClient:
        return WorkloadIdentityClient.from_env()

    @staticmethod
    def for_workload_identity(**options) -> WorkloadIdentityClient:
        return (
            WorkloadIdentityClient(**options)
            if options
            else AuthguardAuthnClient.from_env()
        )

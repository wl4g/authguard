"""Authentication entry point."""
from __future__ import annotations

from .workloadidentity import WorkloadIdentityClient


class AuthguardAuthnClient:
    def __init__(self, workload_identity: WorkloadIdentityClient):
        self._workload_identity = workload_identity

    @classmethod
    def from_env(cls) -> AuthguardAuthnClient:
        return cls(WorkloadIdentityClient.from_env())

    def for_workload_identity(self, **options) -> WorkloadIdentityClient:
        return WorkloadIdentityClient(**options) if options else self._workload_identity

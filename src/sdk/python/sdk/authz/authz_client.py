"""Unified authorization entry point."""
from __future__ import annotations

import os
from .access import (
    GRPC_TARGET_ENV,
    GrpcAccessContextResolver,
    HeaderAccessContextResolver,
    IAccessContextResolver,
)
from .filter import AccessFilter, AccessMiddleware, WsgiApp
from .model import RequestAccess, ResourceSqlMapping, SqlScope
from . import util


class AuthguardAuthzClient:
    def __init__(self, *resolvers: IAccessContextResolver):
        self._resolvers = resolvers

    @classmethod
    def from_env(cls) -> AuthguardAuthzClient:
        resolvers = [HeaderAccessContextResolver.from_env()]
        if os.getenv(GRPC_TARGET_ENV, "").strip():
            resolvers.append(GrpcAccessContextResolver.from_env())
        return cls(*resolvers)

    def for_wsgi_middleware(self, app: WsgiApp) -> AccessMiddleware:
        return AccessMiddleware(app, *self._resolvers)

    def for_access_filter(self) -> AccessFilter:
        return AccessFilter(*self._resolvers)

    @staticmethod
    def current_scope_for_action(action: str, mapping: ResourceSqlMapping) -> SqlScope:
        return util.current_scope_for_action(action, mapping)

    @staticmethod
    def scope_for_action(
        access: RequestAccess, action: str, mapping: ResourceSqlMapping
    ) -> SqlScope:
        return util.scope_for_action(access, action, mapping)

    def close(self) -> None:
        for resolver in self._resolvers:
            close = getattr(resolver, "close", None)
            if callable(close):
                close()

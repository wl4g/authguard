from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import time
from collections.abc import Callable, Sequence
from typing import Any

from sdk.authz.access import require_current, require_current_access
from sdk.authz.model import (
    ACCESS_CONTEXT_VERSION,
    AccessContext,
    PolicyAccessRecord,
    RequestAccess,
    ResourceFilter,
    ResourceSqlMapping,
    SegmentMap,
    SqlScope,
    UrnPattern,
)

ACCESS_CONTEXT_HEADER = "x-authguard-context"
SCOPE_TOKEN_HEADER = "x-authguard-scope-token"
_SIGNED_CONTEXT_PREFIX = "agctx1"
_MIN_SIGNING_KEY_BYTES = 32
REQUEST_ID_HEADER = "x-request-id"

_DEFAULT_LOGGER = logging.getLogger("authguard.adapter")
if not any(isinstance(handler, logging.NullHandler) for handler in _DEFAULT_LOGGER.handlers):
    _DEFAULT_LOGGER.addHandler(logging.NullHandler())
_LOGGER = _DEFAULT_LOGGER
_TELEMETRY_OBSERVER: Callable[[str, dict[str, Any]], None] | None = None


def configure_logger(logger: logging.Logger | None) -> None:
    """Install an application logger; pass ``None`` to disable adapter logging."""

    global _LOGGER
    if logger is None:
        disabled = logging.getLogger("authguard.adapter.disabled")
        disabled.handlers = [logging.NullHandler()]
        disabled.propagate = False
        _LOGGER = disabled
    else:
        _LOGGER = logger


def reset_logger() -> None:
    """Restore the standard ``authguard.adapter`` logging facade."""

    global _LOGGER
    _LOGGER = _DEFAULT_LOGGER


def configure_telemetry_observer(
    observer: Callable[[str, dict[str, Any]], None] | None,
) -> None:
    """Install an app-owned OTel metric/span bridge; ``None`` disables it."""

    global _TELEMETRY_OBSERVER
    _TELEMETRY_OBSERVER = observer


def error_category(error: BaseException | None) -> str:
    """Return an exception class name without including its potentially sensitive message."""

    return type(error).__name__ if error is not None else "unknown"


def safe_log_string(value: str | None) -> str:
    """Bound identifiers and remove control characters before logging."""

    if value is None:
        return "none"
    return "".join("_" if ord(character) < 32 or ord(character) == 127 else character for character in value)[:128]


def _log_debug(event: str, **fields: Any) -> None:
    _log(logging.DEBUG, event, fields)


def _log_warning(event: str, **fields: Any) -> None:
    _log(logging.WARNING, event, fields)


def _log(level: int, event: str, fields: dict[str, Any]) -> None:
    safe_fields = {
        key: safe_log_string(value) if isinstance(value, str) or value is None else value
        for key, value in fields.items()
    }
    if _TELEMETRY_OBSERVER is not None:
        try:
            _TELEMETRY_OBSERVER(event, dict(safe_fields))
        except Exception:  # Observability must never break authorization enforcement.
            pass
    if not _LOGGER.isEnabledFor(level):
        return
    rendered = " ".join(f"{key}={value}" for key, value in safe_fields.items())
    message = f"event={event}" + (f" {rendered}" if rendered else "")
    _LOGGER.log(
        level,
        message,
        extra={"authguard_event": event, "authguard_fields": safe_fields},
    )


def encode_access_context(access_context: AccessContext) -> str:
    validate_access_context(access_context)
    payload = {
        "version": access_context.version,
        "principal_id": access_context.principal_id,
        "action": access_context.action,
        "resource_urn": access_context.resource_urn,
        "allow_resource_urns": list(access_context.allow_resource_urns),
        "deny_resource_urns": list(access_context.deny_resource_urns),
        "policies": [
            {
                "urn": record.urn,
                "scope": record.scope,
                **({"method": record.method} if record.method else {}),
                **({"path_parameters": record.path_parameters} if record.path_parameters else {}),
                **({"row_constraints": record.row_constraints} if record.row_constraints else {}),
                **(
                    {
                        "resource_filter": {
                            **({"selector": record.resource_filter.selector} if record.resource_filter.selector else {}),
                            "key_map": record.resource_filter.key_map,
                        }
                    }
                    if record.resource_filter
                    else {}
                ),
            }
            for record in access_context.policies
        ],
        "policy_revision": access_context.policy_revision,
        "issued_at_epoch_seconds": access_context.issued_at_epoch_seconds,
        "expires_at_epoch_seconds": access_context.expires_at_epoch_seconds,
    }
    return base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode()


def decode_access_context(encoded: str) -> AccessContext:
    started = time.perf_counter()
    try:
        context = _decode_access_context(encoded)
    except ValueError as error:
        _log_debug(
            "authguard.access_context.decode.failed",
            error_category=error_category(error),
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        raise
    _log_debug(
        "authguard.access_context.decode.succeeded",
        principal_id=context.principal_id,
        action=context.action,
        allow_count=len(context.allow_resource_urns),
        deny_count=len(context.deny_resource_urns),
        policy_revision=context.policy_revision,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
    return context


def _decode_access_context(encoded: str) -> AccessContext:
    try:
        padding = "=" * (-len(encoded) % 4)
        raw = base64.b64decode(encoded + padding, altchars=b"-_", validate=True)
        payload: Any = json.loads(raw)
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid Authguard access context") from error
    if not isinstance(payload, dict) or payload.get("version") != ACCESS_CONTEXT_VERSION:
        version = payload.get("version") if isinstance(payload, dict) else None
        raise ValueError(f"unsupported access context version: {version}")
    try:
        allow = _string_tuple(payload["allow_resource_urns"])
        deny = _string_tuple(payload["deny_resource_urns"])
        context = AccessContext(
            version=payload["version"],
            principal_id=_string(payload["principal_id"]),
            action=_string(payload["action"]),
            resource_urn=_string(payload["resource_urn"]),
            allow_resource_urns=allow,
            deny_resource_urns=deny,
            policies=_policy(payload.get("policies")),
            policy_revision=_integer(payload["policy_revision"]),
            issued_at_epoch_seconds=_integer(payload["issued_at_epoch_seconds"]),
            expires_at_epoch_seconds=_integer(payload["expires_at_epoch_seconds"]),
        )
        validate_access_context(context)
        return context
    except (KeyError, TypeError) as error:
        raise ValueError("invalid Authguard access context fields") from error


def sign_access_context(access_context: AccessContext, signing_key: str) -> str:
    return sign_encoded_access_context(encode_access_context(access_context), signing_key)


def sign_encoded_access_context(encoded: str, signing_key: str) -> str:
    key = _validated_signing_key(signing_key)
    signing_input = f"{_SIGNED_CONTEXT_PREFIX}.{encoded}"
    signature = hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return f"{signing_input}.{encoded_signature}"


def verify_signed_access_context(signed_context: str, signing_key: str) -> AccessContext:
    started = time.perf_counter()
    try:
        context = _verify_signed_access_context(signed_context, signing_key)
    except ValueError as error:
        _log_debug(
            "authguard.access_context.verify.failed",
            error_category=error_category(error),
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        raise
    _log_debug(
        "authguard.access_context.verify.succeeded",
        principal_id=context.principal_id,
        action=context.action,
        allow_count=len(context.allow_resource_urns),
        deny_count=len(context.deny_resource_urns),
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
    return context


def _verify_signed_access_context(signed_context: str, signing_key: str) -> AccessContext:
    key = _validated_signing_key(signing_key)
    parts = signed_context.split(".")
    if len(parts) != 3 or parts[0] != _SIGNED_CONTEXT_PREFIX or not parts[1] or not parts[2]:
        raise ValueError("invalid signed Authguard access context format")
    try:
        padding = "=" * (-len(parts[2]) % 4)
        signature = base64.b64decode(parts[2] + padding, altchars=b"-_", validate=True)
    except binascii.Error as error:
        raise ValueError("invalid signed Authguard access context format") from error
    signing_input = f"{parts[0]}.{parts[1]}"
    expected = hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        raise ValueError("invalid signed Authguard access context signature")
    return _decode_access_context(parts[1])


def _validated_signing_key(signing_key: str) -> bytes:
    key = signing_key.encode()
    if len(key) < _MIN_SIGNING_KEY_BYTES:
        raise ValueError(
            f"access context signing key must contain at least {_MIN_SIGNING_KEY_BYTES} bytes"
        )
    return key


def _string(value: Any) -> str:
    if not isinstance(value, str):
        raise TypeError("expected string")
    return value


def _string_tuple(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise TypeError("expected string array")
    return tuple(value)


def _integer(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError("expected integer")
    return value


def validate_access_context(access_context: AccessContext, now: int | None = None) -> None:
    if access_context.version != ACCESS_CONTEXT_VERSION:
        raise ValueError(f"unsupported access context version: {access_context.version}")
    now = int(time.time()) if now is None else now
    if access_context.expires_at_epoch_seconds <= access_context.issued_at_epoch_seconds:
        raise ValueError("access context expiry must be later than issue time")
    if access_context.issued_at_epoch_seconds > now + 30:
        raise ValueError("access context issue time is in the future")
    if access_context.expires_at_epoch_seconds <= now:
        raise ValueError("access context has expired")


def parse_urn_pattern(raw: str) -> UrnPattern:
    parts = raw.split(":", 5)
    if len(parts) != 6 or parts[0] != "urn" or parts[1] != "iam" or ":" in parts[5]:
        raise ValueError(f"invalid authguard urn: {raw}")
    for segment in parts[2:5]:
        if not segment or ("*" in segment and segment != "*"):
            raise ValueError(f"invalid authguard urn segment: {raw}")
    path = tuple(parts[5].split("/"))
    if any(
        segment in {"", ".", ".."}
        or any(char in "%\\?#:" or ord(char) <= 32 or ord(char) == 127 for char in segment)
        for segment in path
    ):
        raise ValueError(f"non-canonical resource path segment: {raw}")
    parameters: set[str] = set()
    for index, segment in enumerate(path):
        if segment == "**" and index != len(path) - 1:
            raise ValueError("** is only allowed as final path segment")
        if "*" in segment and segment not in {"*", "**"}:
            raise ValueError(f"partial wildcard is not supported: {segment}")
        if "{" in segment or "}" in segment:
            if not _path_parameter(segment) or segment in parameters:
                raise ValueError(f"invalid or duplicate path parameter: {segment}")
            parameters.add(segment)
    return UrnPattern(parts[2], parts[3], parts[4], path)


def compile_scope(mapping: ResourceSqlMapping, allow: Sequence[str], deny: Sequence[str]) -> SqlScope:
    return _observe_scope_compilation(len(allow), len(deny), lambda: _compile_scope(mapping, allow, deny))


def _observe_scope_compilation(allow_count: int, deny_count: int, compile_predicate: Callable[[], SqlScope]) -> SqlScope:
    started = time.perf_counter()
    _log_debug(
        "authguard.sql_scope.compile.started",
        allow_count=allow_count,
        deny_count=deny_count,
    )
    try:
        scope = compile_predicate()
    except (ValueError, TypeError) as error:
        _log_debug(
            "authguard.sql_scope.compile.failed",
            allow_count=allow_count,
            deny_count=deny_count,
            error_category=error_category(error),
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        raise
    _log_debug(
        "authguard.sql_scope.compile.succeeded",
        allow_count=allow_count,
        deny_count=deny_count,
        scope_kind=_scope_kind(scope),
        parameter_count=len(scope.args),
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
    return scope


def _compile_scope(mapping: ResourceSqlMapping, allow: Sequence[str], deny: Sequence[str]) -> SqlScope:
    allow_scopes = [
        scope for raw in allow if (scope := _compile_pattern(mapping, parse_urn_pattern(raw))) is not None
    ]
    if not allow_scopes:
        return SqlScope("0=1")

    scope = _or(allow_scopes)
    for raw in deny:
        deny_scope = _compile_pattern(mapping, parse_urn_pattern(raw))
        if deny_scope is None:
            continue
        if deny_scope.where == "1=1":
            return SqlScope("0=1")
        scope = SqlScope(f"({scope.where}) AND NOT ({deny_scope.where})", scope.args + deny_scope.args)
    return scope


def _scope_kind(scope: SqlScope) -> str:
    if scope.where == "0=1":
        return "deny_all"
    if scope.where == "1=1":
        return "allow_all"
    return "filtered"


def current_scope(mapping: ResourceSqlMapping) -> SqlScope:
    grants = require_current()
    return compile_scope(mapping, grants.allow_resource_urns, grants.deny_resource_urns)


def current_scope_for_action(expected_action: str, mapping: ResourceSqlMapping) -> SqlScope:
    return scope_for_action(require_current_access(), expected_action, mapping)


def scope_for_action(
    request_access: RequestAccess, expected_action: str, mapping: ResourceSqlMapping
) -> SqlScope:
    if request_access.action != expected_action:
        _log_debug(
            "authguard.sql_scope.action_mismatch",
            principal_id=request_access.principal_id,
            expected_action=expected_action,
            actual_action=request_access.action,
        )
        raise PermissionError(
            f"authguard action mismatch: expected `{expected_action}`, got `{request_access.action}`"
        )
    return compile_scope(
        mapping,
        request_access.grants.allow_resource_urns,
        request_access.grants.deny_resource_urns,
    )


def _compile_pattern(mapping: ResourceSqlMapping, pattern: UrnPattern) -> SqlScope | None:
    clauses: list[str] = []
    args: list[str] = []
    if not _compile_segment(mapping.service, pattern.service, clauses, args):
        return None
    if not _compile_path(mapping, pattern.path, clauses, args):
        return None
    return _scope(clauses, args)


def _compile_segment(mapping: SegmentMap, pattern: str, clauses: list[str], args: list[str]) -> bool:
    if pattern == "*":
        return True
    if mapping.kind == "constant":
        return mapping.value == pattern
    clauses.append(f"{mapping.value} = ?")
    args.append(pattern)
    return True


def _compile_path(
    mapping: ResourceSqlMapping,
    pattern: tuple[str, ...],
    clauses: list[str],
    args: list[str],
) -> bool:
    pidx = 0
    for path_map in mapping.path:
        if pidx < len(pattern) and pattern[pidx] == "**":
            return True
        if path_map.kind == "literal":
            if pidx >= len(pattern):
                return False
            segment = pattern[pidx]
            if not _single_path_wildcard(segment) and segment != path_map.value:
                return False
            pidx += 1
        elif path_map.kind == "column":
            if pidx >= len(pattern):
                return False
            segment = pattern[pidx]
            if not _single_path_wildcard(segment):
                clauses.append(f"{path_map.value} = ?")
                args.append(segment)
            pidx += 1
        else:
            _compile_remainder(path_map.value, pattern[pidx:], clauses, args)
            pidx = len(pattern)
    return pidx == len(pattern) or (pidx + 1 == len(pattern) and pattern[pidx] == "**")


def _compile_remainder(column: str, remaining: tuple[str, ...], clauses: list[str], args: list[str]) -> None:
    if not remaining or remaining == ("**",):
        return
    if any(_single_path_wildcard(segment) for segment in remaining):
        raise ValueError("wildcard inside a remainder column is not SQL-pushdown safe")
    if remaining[-1] == "**":
        prefix = "/".join(remaining[:-1])
        if prefix:
            clauses.append(f"({column} = ? OR {column} LIKE ?)")
            args.append(prefix)
            args.append(f"{prefix}/%")
        return
    clauses.append(f"{column} = ?")
    args.append("/".join(remaining))


def _scope(clauses: list[str], args: list[str]) -> SqlScope:
    if not clauses:
        return SqlScope("1=1", tuple(args))
    return SqlScope(" AND ".join(clauses), tuple(args))


def _or(scopes: list[SqlScope]) -> SqlScope:
    if len(scopes) == 1:
        return scopes[0]
    if any(scope.where == "1=1" for scope in scopes):
        return SqlScope("1=1")
    return SqlScope(" OR ".join(f"({scope.where})" for scope in scopes), tuple(arg for scope in scopes for arg in scope.args))


def current_scope_for_table(
    action: str, table: str, mapping: ResourceSqlMapping
) -> SqlScope:
    request_access = require_current_access()
    return scope_for_table(request_access, action, table, mapping)


def scope_for_table(
    request_access: RequestAccess,
    expected_action: str,
    table: str,
    mapping: ResourceSqlMapping,
) -> SqlScope:
    if request_access.action != expected_action:
        raise PermissionError("action mismatch")
    scope = compile_policy_scope(request_access.grants.policies, table, mapping)
    for raw in request_access.grants.deny_resource_urns:
        deny_scope = compile_scope(mapping, (raw,), ())
        if deny_scope.where == "1=1":
            return SqlScope("0=1", ())
        if deny_scope.where == "0=1":
            continue
        scope = SqlScope(
            f"({scope.where}) AND NOT ({deny_scope.where})",
            scope.args + deny_scope.args,
        )
    return scope


def compile_policy_scope(
    records: Sequence[PolicyAccessRecord], table: str, mapping: ResourceSqlMapping
) -> SqlScope:
    return _observe_scope_compilation(
        len(records), 0, lambda: _compile_policy_scope(records, table, mapping)
    )


def _compile_policy_scope(
    records: Sequence[PolicyAccessRecord], table: str, mapping: ResourceSqlMapping
) -> SqlScope:
    if not _valid_identifier(table):
        raise ValueError(f"unsafe SQL table identifier: {table}")
    scopes: list[tuple[list[str], list[str]]] = []
    for record in records:
        pattern = parse_urn_pattern(record.urn)
        resource_filter = record.resource_filter
        target = resource_filter.selector if resource_filter and resource_filter.selector else pattern.resource_type
        if target != table:
            continue
        clauses: list[str] = []
        args: list[str] = []
        if not _compile_segment(mapping.service, pattern.service, clauses, args):
            continue
        tenant = record.row_constraints.get("tenant_id")
        if tenant is not None and not _compile_segment(mapping.tenant, tenant, clauses, args):
            continue
        region = record.row_constraints.get("region")
        if region is not None and not _compile_segment(mapping.region, region, clauses, args):
            continue
        if "project_id" in record.row_constraints:
            _append_policy_path_filter(mapping, "project_id", record.row_constraints["project_id"], clauses, args)
        if resource_filter and record.path_parameters:
            for parameter, field in sorted(resource_filter.key_map.items()):
                position = record.path_parameters.get(parameter)
                if position is None or not 0 <= position < len(pattern.path) or pattern.path[position] == "**":
                    raise ValueError(f"invalid position for path parameter: {parameter}")
                _append_policy_path_filter(mapping, field, pattern.path[position], clauses, args)
            scopes.append((clauses, args))
            continue
        step = 1 if resource_filter else 2
        mapped_fields: set[str] = set()
        for index in range(0, len(pattern.path) - 1, step):
            field, value = pattern.path[index], pattern.path[index + 1]
            if field in {"*", "**"}:
                continue
            column = field
            if resource_filter:
                if field not in resource_filter.key_map:
                    continue
                if field in mapped_fields:
                    raise ValueError(f"ambiguous resource mapping: {record.urn}")
                mapped_fields.add(field)
                column = resource_filter.key_map[field]
            _append_policy_path_filter(mapping, column, value, clauses, args)
        if resource_filter and len(mapped_fields) != len(resource_filter.key_map):
            continue
        scopes.append((clauses, args))
    if not scopes:
        return SqlScope("0=1", ())
    if any(not clauses for clauses, _ in scopes):
        return SqlScope("1=1", ())
    if len(scopes) == 1:
        clauses, args = scopes[0]
        return SqlScope(" AND ".join(clauses), tuple(args))
    where: list[str] = []
    params: list[str] = []
    for clauses, args in scopes:
        where.append(" AND ".join(clauses))
        params.extend(args)
    return SqlScope(" OR ".join(f"({clause})" for clause in where), tuple(params))


def _append_policy_path_filter(
    mapping: ResourceSqlMapping, field: str, value: str, clauses: list[str], args: list[str]
) -> None:
    for index, segment in enumerate(mapping.path):
        if segment.kind != "column":
            continue
        literal = mapping.path[index - 1] if index else None
        if segment.value != field and not (literal and literal.kind == "literal" and literal.value == field):
            continue
        if not _valid_identifier(segment.value):
            break
        if not _single_path_wildcard(value) and value != "**":
            clauses.append(f"{segment.value} = ?")
            args.append(value)
        return
    raise ValueError(f"unmapped SQL field: {field}")


def _path_parameter(segment: str) -> bool:
    return segment.startswith("{") and segment.endswith("}") and _valid_identifier(segment[1:-1])


def _single_path_wildcard(segment: str) -> bool:
    return segment == "*" or _path_parameter(segment)


def _valid_identifier(value: str) -> bool:
    return bool(value) and (value[0].isalpha() or value[0] == "_") and all(
        character.isalnum() or character == "_" for character in value[1:]
    )


def _policy(value: object) -> tuple[PolicyAccessRecord, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ValueError("access context policies must be an array")
    records: list[PolicyAccessRecord] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("access context policies record must be an object")
        resource_filter = item.get("resource_filter")
        path_parameters = item.get("path_parameters", {})
        if not isinstance(path_parameters, dict) or any(
            not _valid_identifier(name) or type(position) is not int or position < 0
            for name, position in path_parameters.items()
        ):
            raise ValueError("invalid policy path parameters")
        records.append(
            PolicyAccessRecord(
                path_parameters=path_parameters,
                row_constraints={_string(key): _string(value) for key, value in item.get("row_constraints", {}).items()},
                urn=_string(item["urn"]),
                scope=_string(item["scope"]),
                method=_string(item["method"]) if item.get("method") else None,
                resource_filter=(
                    ResourceFilter(
                        selector=_string(resource_filter["selector"]) if "selector" in resource_filter else None,
                        key_map={
                            _string(key): _string(column)
                            for key, column in resource_filter.get("key_map", {}).items()
                        },
                    )
                    if resource_filter
                    else None
                ),
            )
        )
    return tuple(records)

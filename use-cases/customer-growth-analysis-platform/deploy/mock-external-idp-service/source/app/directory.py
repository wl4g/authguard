"""Persistent corporate directory with immutable IDs and optimistic updates."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import uuid


class DirectoryError(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


class DirectoryRepository:
    KINDS = {"user": "USER", "group": "GROUP", "workload": "WORKLOAD"}
    ATTRIBUTES = {
        "username",
        "displayName",
        "email",
        "active",
        "employeeNumber",
        "department",
    }

    def __init__(self):
        self.path = Path(
            os.getenv("MOCK_IDP_DIRECTORY_DATABASE", "/var/lib/mock-idp/directory.db")
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS directory_entries (id TEXT PRIMARY KEY, kind TEXT NOT NULL, username TEXT NOT NULL, revision INTEGER NOT NULL, attributes TEXT NOT NULL, UNIQUE(kind, username))"
            )
            database.execute(
                "CREATE TABLE IF NOT EXISTS directory_metadata (id INTEGER PRIMARY KEY)"
            )
            if database.execute(
                "INSERT OR IGNORE INTO directory_metadata VALUES (1)"
            ).rowcount:
                for kind, name in (
                    ("USER", "corporate-analyst"),
                    ("GROUP", "corporate-analytics"),
                    ("WORKLOAD", "corporate-reporting"),
                ):
                    attributes = {
                        "username": name,
                        "displayName": name.replace("-", " ").title(),
                        "email": name + "@example-corp.example",
                        "active": True,
                        "employeeNumber": "STAFF-1024" if kind == "USER" else "",
                        "department": "Customer Growth",
                    }
                    database.execute(
                        "INSERT INTO directory_entries VALUES (?, ?, ?, 1, ?)",
                        (str(uuid.uuid4()), kind, name, json.dumps(attributes)),
                    )

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    @classmethod
    def kind(cls, value):
        if value not in cls.KINDS:
            raise DirectoryError(404, "unknown_directory_kind")
        return cls.KINDS[value]

    @staticmethod
    def projection(row):
        return {
            **json.loads(row["attributes"]),
            "id": row["id"],
            "kind": row["kind"],
            "revision": row["revision"],
        }

    def search(self, kind, text, offset, limit):
        if not 0 <= offset <= 100000 or not 1 <= limit <= 100 or len(text) > 256:
            raise DirectoryError(400, "invalid_search")
        text = text.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        pattern = "%" + text + "%"
        with self.connect() as database:
            rows = database.execute(
                "SELECT * FROM directory_entries WHERE kind=? AND (username LIKE ? ESCAPE '!' OR json_extract(attributes, '$.email') LIKE ? ESCAPE '!' OR json_extract(attributes, '$.displayName') LIKE ? ESCAPE '!') ORDER BY id LIMIT ? OFFSET ?",
                (self.kind(kind), pattern, pattern, pattern, limit, offset),
            ).fetchall()
        return [self.projection(row) for row in rows]

    def get(self, kind, identifier):
        with self.connect() as database:
            row = database.execute(
                "SELECT * FROM directory_entries WHERE kind=? AND id=?",
                (self.kind(kind), identifier),
            ).fetchone()
        if row is None:
            raise DirectoryError(404, "identity_not_found")
        return self.projection(row)

    @classmethod
    def attributes(cls, value, *, partial=False):
        if not isinstance(value, dict) or set(value) - cls.ATTRIBUTES:
            raise DirectoryError(422, "unknown_or_immutable_attribute")
        if not partial and not {"username", "displayName", "active"}.issubset(value):
            raise DirectoryError(422, "missing_identity_attributes")
        for key, field in value.items():
            if key == "active":
                if type(field) is not bool:
                    raise DirectoryError(422, "invalid_active")
            elif (
                not isinstance(field, str)
                or len(field) > 256
                or (key in ("username", "displayName") and not field.strip())
            ):
                raise DirectoryError(422, "invalid_identity_attribute")
        return value

    def create(self, kind, body):
        attributes = self.attributes(body)
        identifier = str(uuid.uuid4())
        try:
            with self.connect() as database:
                database.execute(
                    "INSERT INTO directory_entries VALUES (?, ?, ?, 1, ?)",
                    (
                        identifier,
                        self.kind(kind),
                        attributes["username"],
                        json.dumps(attributes),
                    ),
                )
        except sqlite3.IntegrityError as failure:
            raise DirectoryError(409, "identity_conflict") from failure
        return self.get(kind, identifier)

    def update(self, kind, identifier, body, revision):
        existing = self.get(kind, identifier)
        attributes = {
            key: value for key, value in existing.items() if key in self.ATTRIBUTES
        }
        attributes.update(self.attributes(body, partial=True))
        try:
            with self.connect() as database:
                changed = database.execute(
                    "UPDATE directory_entries SET username=?, attributes=?, revision=revision+1 WHERE id=? AND kind=? AND revision=?",
                    (
                        attributes["username"],
                        json.dumps(attributes),
                        identifier,
                        self.kind(kind),
                        revision,
                    ),
                ).rowcount
        except sqlite3.IntegrityError as failure:
            raise DirectoryError(409, "identity_conflict") from failure
        if not changed:
            raise DirectoryError(412, "revision_conflict")
        return self.get(kind, identifier)

    def delete(self, kind, identifier, revision):
        self.get(kind, identifier)
        with self.connect() as database:
            changed = database.execute(
                "DELETE FROM directory_entries WHERE id=? AND kind=? AND revision=?",
                (identifier, self.kind(kind), revision),
            ).rowcount
        if not changed:
            raise DirectoryError(412, "revision_conflict")

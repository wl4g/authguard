CREATE TABLE IF NOT EXISTS iam_entitlement_definition (
  urn TEXT PRIMARY KEY CHECK (urn LIKE 'urn:iam:%'),
  service TEXT NOT NULL CHECK (TRIM(service) <> ''),
  scopes TEXT NOT NULL,
  conditions TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS iam_entitlement_request (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  resource_urn TEXT NOT NULL REFERENCES iam_entitlement_definition(urn),
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
  reviewer_id BLOB,
  review_note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  decided_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_pending
  ON iam_entitlement_request(principal_id, resource_urn) WHERE status = 'PENDING';
CREATE INDEX IF NOT EXISTS idx_iam_entitlement_request_principal
  ON iam_entitlement_request(principal_id, id);

CREATE TABLE IF NOT EXISTS iam_entitlement_grant (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  resource_urn TEXT NOT NULL REFERENCES iam_entitlement_definition(urn),
  granted_by BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_by BLOB,
  revoked_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_active
  ON iam_entitlement_grant(principal_id, resource_urn) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS iam_entitlement_approver (
  principal_id BLOB NOT NULL PRIMARY KEY REFERENCES iam_principal(id) ON DELETE CASCADE,
  granted_by BLOB NOT NULL,
  created_at INTEGER NOT NULL
);

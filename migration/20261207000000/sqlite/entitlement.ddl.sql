CREATE TABLE IF NOT EXISTS iam_entitlement_definition (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  urn TEXT NOT NULL CHECK (urn LIKE 'urn:iam:%'),
  partition TEXT NOT NULL CHECK (TRIM(partition) <> ''),
  service TEXT NOT NULL CHECK (TRIM(service) <> ''),
  tenant TEXT NOT NULL CHECK (TRIM(tenant) <> ''),
  region TEXT NOT NULL CHECK (TRIM(region) <> ''),
  scope TEXT NOT NULL CHECK (TRIM(scope) <> ''),
  method TEXT,
  conditions TEXT NOT NULL DEFAULT '{}',
  resource_filter TEXT,
  UNIQUE (service, scope)
);

CREATE TABLE IF NOT EXISTS iam_entitlement_request (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
  reviewer_id BLOB,
  review_note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  decided_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_pending
  ON iam_entitlement_request(principal_id, scope) WHERE status = 'PENDING';
CREATE INDEX IF NOT EXISTS idx_iam_entitlement_request_principal
  ON iam_entitlement_request(principal_id, id);

CREATE TABLE IF NOT EXISTS iam_entitlement_grant (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  granted_by BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_by BLOB,
  revoked_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_active
  ON iam_entitlement_grant(principal_id, scope) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS iam_entitlement_approver (
  principal_id BLOB NOT NULL PRIMARY KEY REFERENCES iam_principal(id) ON DELETE CASCADE,
  granted_by BLOB NOT NULL,
  created_at INTEGER NOT NULL
);

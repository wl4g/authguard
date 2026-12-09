CREATE TABLE IF NOT EXISTS iam_entitlement_definition (
  urn TEXT PRIMARY KEY CHECK (urn LIKE 'urn:iam:%'),
  service TEXT NOT NULL CHECK (TRIM(service) <> ''),
  scopes JSONB NOT NULL CHECK (jsonb_typeof(scopes) = 'array'),
  conditions JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(conditions) = 'object')
);

CREATE TABLE IF NOT EXISTS iam_entitlement_request (
  id UUID PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  resource_urn TEXT NOT NULL REFERENCES iam_entitlement_definition(urn),
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
  reviewer_id UUID,
  review_note TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL,
  decided_at BIGINT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_pending
  ON iam_entitlement_request(principal_id, resource_urn) WHERE status = 'PENDING';
CREATE INDEX IF NOT EXISTS idx_iam_entitlement_request_principal
  ON iam_entitlement_request(principal_id, id);

CREATE TABLE IF NOT EXISTS iam_entitlement_grant (
  id UUID PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  resource_urn TEXT NOT NULL REFERENCES iam_entitlement_definition(urn),
  granted_by UUID NOT NULL,
  created_at BIGINT NOT NULL,
  revoked_by UUID,
  revoked_at BIGINT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_active
  ON iam_entitlement_grant(principal_id, resource_urn) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS iam_entitlement_approver (
  principal_id UUID PRIMARY KEY REFERENCES iam_principal(id) ON DELETE CASCADE,
  granted_by UUID NOT NULL,
  created_at BIGINT NOT NULL
);

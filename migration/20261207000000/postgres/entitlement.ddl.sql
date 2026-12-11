CREATE TABLE IF NOT EXISTS iam_entitlement_definition (
  id UUID PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7),
  urn TEXT NOT NULL CHECK (urn LIKE 'urn:iam:%'),
  partition TEXT NOT NULL CHECK (TRIM(partition) <> ''),
  service TEXT NOT NULL CHECK (TRIM(service) <> ''),
  tenant TEXT NOT NULL CHECK (TRIM(tenant) <> ''),
  region TEXT NOT NULL CHECK (TRIM(region) <> ''),
  scope TEXT NOT NULL CHECK (TRIM(scope) <> ''),
  method TEXT,
  conditions JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(conditions) = 'object'),
  resource_filter JSONB CHECK (resource_filter IS NULL OR jsonb_typeof(resource_filter) = 'object'),
  UNIQUE (service, scope)
);

CREATE TABLE IF NOT EXISTS iam_entitlement_request (
  id UUID PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
  reviewer_id UUID,
  review_note TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL,
  decided_at BIGINT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_pending
  ON iam_entitlement_request(principal_id, scope) WHERE status = 'PENDING';
CREATE INDEX IF NOT EXISTS idx_iam_entitlement_request_principal
  ON iam_entitlement_request(principal_id, id);

CREATE TABLE IF NOT EXISTS iam_entitlement_grant (
  id UUID PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  granted_by UUID NOT NULL,
  created_at BIGINT NOT NULL,
  revoked_by UUID,
  revoked_at BIGINT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_entitlement_active
  ON iam_entitlement_grant(principal_id, scope) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS iam_entitlement_approver (
  principal_id UUID PRIMARY KEY REFERENCES iam_principal(id) ON DELETE CASCADE,
  granted_by UUID NOT NULL,
  created_at BIGINT NOT NULL
);

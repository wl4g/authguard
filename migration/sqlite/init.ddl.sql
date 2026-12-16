-- Canonical IAM schema. All internal keys are application-generated UUID v7.
-- PostgreSQL stores UUID natively; SQLite stores the same 16 bytes as BLOB.
CREATE TABLE IF NOT EXISTS iam_principal (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  kind TEXT NOT NULL CHECK (kind IN ('USER', 'WORKLOAD', 'GROUP')),
  display_name TEXT NOT NULL CHECK (TRIM(display_name) <> ''),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  authorization_state JSON NOT NULL DEFAULT '{}',
  last_seen_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_iam_principal_display_name_prefix ON iam_principal (LOWER(display_name));

CREATE TABLE IF NOT EXISTS iam_principal_identity (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (TRIM(provider) <> ''),
  issuer TEXT NOT NULL CHECK (TRIM(issuer) <> ''),
  subject TEXT NOT NULL CHECK (TRIM(subject) <> ''),
  claims JSON NOT NULL DEFAULT '{}',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_authenticated_at TIMESTAMP,
  UNIQUE (provider, issuer, subject)
);
CREATE INDEX IF NOT EXISTS idx_iam_principal_identity_principal ON iam_principal_identity(principal_id);

CREATE TABLE IF NOT EXISTS iam_credential (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  principal_id BLOB REFERENCES iam_principal(id) ON DELETE CASCADE,
  identity_provider TEXT,
  identity_issuer TEXT,
  identity_subject TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('password', 'totp', 'webauthn')),
  credential_key TEXT,
  secret_data TEXT,
  credential_data JSON,
  revoked_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK ((kind IN ('password', 'totp') AND secret_data IS NOT NULL) OR
         (kind = 'webauthn' AND credential_key IS NOT NULL AND credential_data IS NOT NULL)),
  CHECK (principal_id IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_credential_key ON iam_credential(kind, credential_key)
  WHERE kind IN ('password', 'webauthn') AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_iam_credential_identity ON iam_credential(identity_provider, identity_issuer, identity_subject, kind);
CREATE INDEX IF NOT EXISTS idx_iam_credential_principal ON iam_credential(principal_id, kind);

CREATE TABLE IF NOT EXISTS iam_action (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  identifier TEXT NOT NULL UNIQUE CHECK (TRIM(identifier) <> ''),
  description TEXT NOT NULL DEFAULT '',
  route_matchers JSON NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS iam_role (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  name TEXT NOT NULL UNIQUE CHECK (TRIM(name) <> ''),
  description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS iam_role_action (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  role_id BLOB NOT NULL REFERENCES iam_role(id) ON DELETE CASCADE,
  action_id BLOB NOT NULL REFERENCES iam_action(id) ON DELETE RESTRICT,
  UNIQUE (role_id, action_id)
);
CREATE TABLE IF NOT EXISTS iam_role_binding (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  role_id BLOB NOT NULL REFERENCES iam_role(id) ON DELETE RESTRICT,
  effect TEXT NOT NULL CHECK (effect IN ('ALLOW', 'DENY')),
  resource_urn TEXT NOT NULL CHECK (TRIM(resource_urn) LIKE 'urn:iam:%'),
  conditions JSON NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_iam_role_binding_principal ON iam_role_binding(principal_id);
CREATE INDEX IF NOT EXISTS idx_iam_role_binding_role ON iam_role_binding(role_id);
CREATE INDEX IF NOT EXISTS idx_iam_role_binding_resource ON iam_role_binding(resource_urn);

-- Resource entitlements.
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

-- Dynamic federation registrations. Protocol configuration contains secret references.
CREATE TABLE IF NOT EXISTS iam_federation_provider (
    id TEXT PRIMARY KEY NOT NULL,
    tenant_id TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml2', 'oauth2')),
    enabled BOOLEAN NOT NULL,
    email_domain TEXT NOT NULL CHECK (email_domain = lower(email_domain)),
    display_name TEXT NOT NULL,
    config_json TEXT NOT NULL CHECK (json_valid(config_json) AND json_type(config_json) = 'object'),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_federation_provider_email_domain
    ON iam_federation_provider(email_domain);
CREATE INDEX IF NOT EXISTS idx_iam_federation_provider_tenant_protocol
    ON iam_federation_provider(tenant_id, protocol);
CREATE INDEX IF NOT EXISTS idx_iam_federation_provider_enabled
    ON iam_federation_provider(enabled);

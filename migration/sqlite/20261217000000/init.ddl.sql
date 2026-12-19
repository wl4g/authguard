-- Canonical IAM schema. All internal keys are application-generated UUID v7.
-- PostgreSQL stores UUID natively; SQLite stores the same 16 bytes as BLOB.
CREATE TABLE IF NOT EXISTS iam_principal (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
  kind TEXT NOT NULL CHECK (kind IN ('USER', 'WORKLOAD', 'GROUP')),
  display_name TEXT NOT NULL CHECK (TRIM(display_name) <> ''),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  authorization_state TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(authorization_state) AND json_type(authorization_state) = 'object'),
  last_seen_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER)),
  updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER))
) STRICT;
CREATE INDEX IF NOT EXISTS idx_iam_principal_display_name_prefix ON iam_principal (LOWER(display_name));

CREATE TABLE IF NOT EXISTS iam_authn_principal_link (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  provider TEXT NOT NULL CHECK (TRIM(provider) <> ''),
  issuer TEXT NOT NULL CHECK (TRIM(issuer) <> ''),
  subject TEXT NOT NULL CHECK (TRIM(subject) <> ''),
  claims TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(claims) AND json_type(claims) = 'object'),
  created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER)),
  last_authenticated_at INTEGER,
  UNIQUE (provider, issuer, subject)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_iam_principal_identity_principal ON iam_authn_principal_link(principal_id);

CREATE TABLE IF NOT EXISTS iam_authn_credential (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  identity_provider TEXT,
  identity_issuer TEXT,
  identity_subject TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('password', 'totp', 'webauthn')),
  credential_key TEXT,
  secret_data TEXT,
  credential_data TEXT CHECK (credential_data IS NULL OR (json_valid(credential_data) AND json_type(credential_data) = 'object')),
  revoked_at INTEGER,
  created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER)),
  updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER)),
  CHECK ((kind IN ('password', 'totp') AND secret_data IS NOT NULL AND TRIM(secret_data) <> '') OR
         (kind = 'webauthn' AND secret_data IS NULL AND credential_key IS NOT NULL AND credential_data IS NOT NULL))
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_credential_key ON iam_authn_credential(kind, credential_key)
  WHERE kind IN ('password', 'webauthn') AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_iam_credential_identity ON iam_authn_credential(identity_provider, identity_issuer, identity_subject, kind);
CREATE INDEX IF NOT EXISTS idx_iam_credential_principal ON iam_authn_credential(principal_id, kind);

-- Stable policy definitions and project ownership.
CREATE TABLE IF NOT EXISTS iam_project (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
    name TEXT NOT NULL UNIQUE CHECK (TRIM(name) <> ''),
    display_name TEXT NOT NULL CHECK (TRIM(display_name) <> ''),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    attributes TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(attributes) AND json_type(attributes) = 'object'),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
) STRICT;

CREATE TABLE IF NOT EXISTS iam_authz_policy (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
    project_id BLOB REFERENCES iam_project(id) ON DELETE RESTRICT,
    service TEXT NOT NULL CHECK (TRIM(service) <> ''),
    scope TEXT NOT NULL CHECK (TRIM(scope) <> ''),
    urn TEXT NOT NULL CHECK (substr(urn, 1, 8) = 'urn:iam:'),
    method TEXT CHECK (method IS NULL OR method IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    statements TEXT NOT NULL CHECK (json_valid(statements) AND json_type(statements) = 'array' AND json_array_length(statements) > 0),
    resource_mapping TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(resource_mapping) AND json_type(resource_mapping) = 'object'),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
    UNIQUE (id, project_id),
    UNIQUE (project_id, service, scope, version)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_policy_shared
    ON iam_authz_policy(service, scope, version) WHERE project_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_iam_authz_policy_route
    ON iam_authz_policy(service, project_id, urn, method) WHERE status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS iam_authz_role (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
  project_id BLOB REFERENCES iam_project(id) ON DELETE RESTRICT,
  name TEXT NOT NULL CHECK (TRIM(name) <> ''),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  request_config TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(request_config) AND json_type(request_config) = 'object'),
  created_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER)),
  updated_at INTEGER NOT NULL DEFAULT (CAST(unixepoch('subsec') * 1000 AS INTEGER)) CHECK (updated_at >= created_at),
  UNIQUE (project_id, name, version)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_role_shared
  ON iam_authz_role(name, version) WHERE project_id IS NULL;
CREATE TABLE IF NOT EXISTS iam_authz_role_policy (
  role_id BLOB NOT NULL REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  policy_id BLOB NOT NULL REFERENCES iam_authz_policy(id) ON DELETE RESTRICT,
  PRIMARY KEY (role_id, policy_id)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_iam_authz_role_policy_policy ON iam_authz_role_policy(policy_id);

CREATE TABLE IF NOT EXISTS iam_authz_approver (
  id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  project_id BLOB NOT NULL REFERENCES iam_project(id) ON DELETE RESTRICT,
  policy_id BLOB,
  role_id BLOB REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  resource_urn TEXT CHECK (resource_urn IS NULL OR SUBSTR(resource_urn, 1, 8) = 'urn:iam:'),
  granted_by BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  granted_at INTEGER NOT NULL,
  valid_from INTEGER NOT NULL,
  expires_at INTEGER,
  revoked_by BLOB REFERENCES iam_principal(id) ON DELETE RESTRICT,
  revoked_at INTEGER,
  UNIQUE (id, principal_id, project_id),
  CHECK (role_id IS NULL OR policy_id IS NULL),
  FOREIGN KEY (policy_id, project_id) REFERENCES iam_authz_policy(id, project_id) ON DELETE RESTRICT,
  CHECK (expires_at IS NULL OR expires_at > valid_from),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_approver_active
  ON iam_authz_approver (principal_id, project_id, (COALESCE(hex(policy_id), '')), (COALESCE(hex(role_id), '')), (COALESCE(resource_urn, ''))) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS iam_authz_binding_request (
  id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  requested_by BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  project_id BLOB NOT NULL REFERENCES iam_project(id) ON DELETE RESTRICT,
  policy_id BLOB,
  role_id BLOB REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  resource_urn TEXT CHECK (resource_urn IS NULL OR SUBSTR(resource_urn, 1, 8) = 'urn:iam:'),
  conditions TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(conditions) AND json_type(conditions) = 'object'),
  reason TEXT NOT NULL CHECK (TRIM(reason) <> ''),
  duration_seconds INTEGER CHECK (duration_seconds BETWEEN 1 AND 4294967295),
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
  reviewer_id BLOB REFERENCES iam_principal(id) ON DELETE RESTRICT,
  approver_id BLOB,
  review_note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  decided_at INTEGER,
  FOREIGN KEY (policy_id, project_id) REFERENCES iam_authz_policy(id, project_id) ON DELETE RESTRICT,
  UNIQUE (id, principal_id, project_id, policy_id, reviewer_id),
  UNIQUE (id, principal_id, project_id, role_id, reviewer_id),
  CHECK ((role_id IS NULL) <> (policy_id IS NULL)),
  FOREIGN KEY (approver_id, reviewer_id, project_id) REFERENCES iam_authz_approver(id, principal_id, project_id) ON DELETE RESTRICT,
  CHECK (reviewer_id IS NULL OR (reviewer_id <> principal_id AND reviewer_id <> requested_by)),
  CHECK (decided_at IS NULL OR decided_at >= created_at),
  CHECK ((status = 'PENDING' AND reviewer_id IS NULL AND approver_id IS NULL AND decided_at IS NULL)
      OR (status = 'CANCELLED' AND reviewer_id IS NULL AND approver_id IS NULL AND decided_at IS NOT NULL)
      OR (status IN ('APPROVED', 'REJECTED') AND reviewer_id IS NOT NULL AND approver_id IS NOT NULL AND decided_at IS NOT NULL))
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_binding_request_pending
  ON iam_authz_binding_request(principal_id, project_id, policy_id, (COALESCE(resource_urn, ''))) WHERE status = 'PENDING' AND policy_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_role_request_pending
  ON iam_authz_binding_request(principal_id, project_id, role_id, (COALESCE(resource_urn, ''))) WHERE status = 'PENDING' AND role_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_iam_authz_binding_request_principal
  ON iam_authz_binding_request(principal_id, id);

CREATE TABLE IF NOT EXISTS iam_authz_binding (
  id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7' AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
  principal_id BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  project_id BLOB NOT NULL REFERENCES iam_project(id) ON DELETE RESTRICT,
  policy_id BLOB,
  role_id BLOB REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  resource_urn TEXT CHECK (resource_urn IS NULL OR SUBSTR(resource_urn, 1, 8) = 'urn:iam:'),
  conditions TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(conditions) AND json_type(conditions) = 'object'),
  request_id BLOB UNIQUE REFERENCES iam_authz_binding_request(id) ON DELETE RESTRICT,
  granted_by BLOB NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  granted_at INTEGER NOT NULL,
  valid_from INTEGER NOT NULL,
  expires_at INTEGER,
  revoked_by BLOB REFERENCES iam_principal(id) ON DELETE RESTRICT,
  revoked_at INTEGER,
  FOREIGN KEY (policy_id, project_id) REFERENCES iam_authz_policy(id, project_id) ON DELETE RESTRICT,
  FOREIGN KEY (request_id, principal_id, project_id, policy_id, granted_by)
    REFERENCES iam_authz_binding_request(id, principal_id, project_id, policy_id, reviewer_id) ON DELETE RESTRICT,
  CHECK ((role_id IS NULL) <> (policy_id IS NULL)),
  FOREIGN KEY (request_id, principal_id, project_id, role_id, granted_by)
    REFERENCES iam_authz_binding_request(id, principal_id, project_id, role_id, reviewer_id) ON DELETE RESTRICT,
  CHECK (expires_at IS NULL OR expires_at > valid_from),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_iam_authz_binding_active
  ON iam_authz_binding(principal_id, project_id, policy_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_binding_permanent
  ON iam_authz_binding(principal_id, project_id, policy_id, (COALESCE(resource_urn, ''))) WHERE revoked_at IS NULL AND expires_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_iam_authz_binding_active_role
  ON iam_authz_binding(principal_id, project_id, role_id) WHERE revoked_at IS NULL AND role_id IS NOT NULL;

-- Dynamic federation registrations. Protocol configuration contains secret references.
CREATE TABLE IF NOT EXISTS iam_authn_federation_provider (
    id BLOB PRIMARY KEY NOT NULL CHECK (length(id) = 16 AND substr(hex(id), 13, 1) = '7'
        AND substr(hex(id), 17, 1) IN ('8', '9', 'A', 'B')),
    name TEXT NOT NULL UNIQUE CHECK (TRIM(name) <> ''),
    tenant_id TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml2', 'oauth2')),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    email_domain TEXT NOT NULL CHECK (email_domain = lower(trim(email_domain)) AND email_domain <> ''),
    display_name TEXT NOT NULL CHECK (TRIM(display_name) <> ''),
    config_json TEXT NOT NULL CHECK (json_valid(config_json) AND json_type(config_json) = 'object'),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL CHECK (updated_at >= created_at)
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_federation_provider_email_domain
    ON iam_authn_federation_provider(email_domain);
CREATE INDEX IF NOT EXISTS idx_iam_federation_provider_tenant_protocol
    ON iam_authn_federation_provider(tenant_id, protocol);
CREATE INDEX IF NOT EXISTS idx_iam_federation_provider_enabled
    ON iam_authn_federation_provider(enabled);

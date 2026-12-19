-- Canonical IAM schema. All internal keys are application-generated UUID v7.
-- PostgreSQL stores UUID natively; SQLite stores the same 16 bytes as BLOB.
CREATE TABLE IF NOT EXISTS iam_principal (
  id UUID NOT NULL PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
  kind TEXT NOT NULL CHECK (kind IN ('USER', 'WORKLOAD', 'GROUP')),
  display_name TEXT NOT NULL CHECK (TRIM(display_name) <> ''),
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  authorization_state JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(authorization_state) = 'object'),
  last_seen_at BIGINT,
  created_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT),
  updated_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT)
);
CREATE INDEX IF NOT EXISTS idx_iam_principal_display_name_prefix ON iam_principal (LOWER(display_name));

CREATE TABLE IF NOT EXISTS iam_authn_principal_link (
  id UUID NOT NULL PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  provider TEXT NOT NULL CHECK (TRIM(provider) <> ''),
  issuer TEXT NOT NULL CHECK (TRIM(issuer) <> ''),
  subject TEXT NOT NULL CHECK (TRIM(subject) <> ''),
  claims JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(claims) = 'object'),
  created_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT),
  last_authenticated_at BIGINT,
  UNIQUE (provider, issuer, subject)
);
CREATE INDEX IF NOT EXISTS idx_iam_principal_identity_principal ON iam_authn_principal_link(principal_id);

CREATE TABLE IF NOT EXISTS iam_authn_credential (
  id UUID NOT NULL PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  identity_provider TEXT,
  identity_issuer TEXT,
  identity_subject TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('password', 'totp', 'webauthn')),
  credential_key TEXT,
  secret_data TEXT,
  credential_data JSONB CHECK (credential_data IS NULL OR jsonb_typeof(credential_data) = 'object'),
  revoked_at BIGINT,
  created_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT),
  updated_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT),
  CHECK ((kind IN ('password', 'totp') AND secret_data IS NOT NULL AND TRIM(secret_data) <> '') OR
         (kind = 'webauthn' AND secret_data IS NULL AND credential_key IS NOT NULL AND credential_data IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iam_credential_key ON iam_authn_credential(kind, credential_key)
  WHERE kind IN ('password', 'webauthn') AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_iam_credential_identity ON iam_authn_credential(identity_provider, identity_issuer, identity_subject, kind);
CREATE INDEX IF NOT EXISTS idx_iam_credential_principal ON iam_authn_credential(principal_id, kind);

-- Stable policy definitions and project ownership.
CREATE TABLE IF NOT EXISTS iam_project (
    id UUID PRIMARY KEY NOT NULL CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
    name TEXT NOT NULL UNIQUE CHECK (TRIM(name) <> ''),
    display_name TEXT NOT NULL CHECK (TRIM(display_name) <> ''),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    attributes JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(attributes) = 'object'),
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL CHECK (updated_at >= created_at)
);

CREATE TABLE IF NOT EXISTS iam_authz_policy (
    id UUID PRIMARY KEY NOT NULL CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
    project_id UUID REFERENCES iam_project(id) ON DELETE RESTRICT,
    service TEXT NOT NULL CHECK (TRIM(service) <> ''),
    scope TEXT NOT NULL CHECK (TRIM(scope) <> ''),
    urn TEXT NOT NULL CHECK (substr(urn, 1, 8) = 'urn:iam:'),
    method TEXT CHECK (method IS NULL OR method IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE')),
    version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    statements JSONB NOT NULL CHECK (jsonb_typeof(statements) = 'array' AND jsonb_array_length(statements) > 0),
    resource_mapping JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(resource_mapping) = 'object'),
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL CHECK (updated_at >= created_at),
    UNIQUE (id, project_id),
    UNIQUE (project_id, service, scope, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_policy_shared
    ON iam_authz_policy(service, scope, version) WHERE project_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_iam_authz_policy_route
    ON iam_authz_policy(service, project_id, urn, method) WHERE status = 'ACTIVE';

CREATE TABLE IF NOT EXISTS iam_authz_role (
  id UUID NOT NULL PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
  project_id UUID REFERENCES iam_project(id) ON DELETE RESTRICT,
  name TEXT NOT NULL CHECK (TRIM(name) <> ''),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  request_config JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(request_config) = 'object'),
  created_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT),
  updated_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM CURRENT_TIMESTAMP) * 1000)::BIGINT) CHECK (updated_at >= created_at),
  UNIQUE (project_id, name, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_role_shared
  ON iam_authz_role(name, version) WHERE project_id IS NULL;
CREATE TABLE IF NOT EXISTS iam_authz_role_policy (
  role_id UUID NOT NULL REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  policy_id UUID NOT NULL REFERENCES iam_authz_policy(id) ON DELETE RESTRICT,
  PRIMARY KEY (role_id, policy_id)
);
CREATE INDEX IF NOT EXISTS idx_iam_authz_role_policy_policy ON iam_authz_role_policy(policy_id);

CREATE TABLE IF NOT EXISTS iam_authz_approver (
  id UUID NOT NULL PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  project_id UUID NOT NULL REFERENCES iam_project(id) ON DELETE RESTRICT,
  policy_id UUID,
  role_id UUID REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  resource_urn TEXT CHECK (resource_urn IS NULL OR SUBSTR(resource_urn, 1, 8) = 'urn:iam:'),
  granted_by UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  granted_at BIGINT NOT NULL,
  valid_from BIGINT NOT NULL,
  expires_at BIGINT,
  revoked_by UUID REFERENCES iam_principal(id) ON DELETE RESTRICT,
  revoked_at BIGINT,
  UNIQUE (id, principal_id, project_id),
  CHECK (role_id IS NULL OR policy_id IS NULL),
  FOREIGN KEY (policy_id, project_id) REFERENCES iam_authz_policy(id, project_id) ON DELETE RESTRICT,
  CHECK (expires_at IS NULL OR expires_at > valid_from),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_approver_active
  ON iam_authz_approver (principal_id, project_id, (COALESCE(CAST(policy_id AS TEXT), '')), (COALESCE(CAST(role_id AS TEXT), '')), (COALESCE(resource_urn, ''))) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS iam_authz_binding_request (
  id UUID PRIMARY KEY NOT NULL CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  requested_by UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  project_id UUID NOT NULL REFERENCES iam_project(id) ON DELETE RESTRICT,
  policy_id UUID,
  role_id UUID REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  resource_urn TEXT CHECK (resource_urn IS NULL OR SUBSTR(resource_urn, 1, 8) = 'urn:iam:'),
  conditions JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(conditions) = 'object'),
  reason TEXT NOT NULL CHECK (TRIM(reason) <> ''),
  duration_seconds BIGINT CHECK (duration_seconds BETWEEN 1 AND 4294967295),
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')),
  reviewer_id UUID REFERENCES iam_principal(id) ON DELETE RESTRICT,
  approver_id UUID,
  review_note TEXT NOT NULL DEFAULT '',
  created_at BIGINT NOT NULL,
  decided_at BIGINT,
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
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_binding_request_pending
  ON iam_authz_binding_request(principal_id, project_id, policy_id, (COALESCE(resource_urn, ''))) WHERE status = 'PENDING' AND policy_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_role_request_pending
  ON iam_authz_binding_request(principal_id, project_id, role_id, (COALESCE(resource_urn, ''))) WHERE status = 'PENDING' AND role_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_iam_authz_binding_request_principal
  ON iam_authz_binding_request(principal_id, id);

CREATE TABLE IF NOT EXISTS iam_authz_binding (
  id UUID PRIMARY KEY NOT NULL CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
  principal_id UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  project_id UUID NOT NULL REFERENCES iam_project(id) ON DELETE RESTRICT,
  policy_id UUID,
  role_id UUID REFERENCES iam_authz_role(id) ON DELETE RESTRICT,
  resource_urn TEXT CHECK (resource_urn IS NULL OR SUBSTR(resource_urn, 1, 8) = 'urn:iam:'),
  conditions JSONB NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(conditions) = 'object'),
  request_id UUID UNIQUE REFERENCES iam_authz_binding_request(id) ON DELETE RESTRICT,
  granted_by UUID NOT NULL REFERENCES iam_principal(id) ON DELETE RESTRICT,
  granted_at BIGINT NOT NULL,
  valid_from BIGINT NOT NULL,
  expires_at BIGINT,
  revoked_by UUID REFERENCES iam_principal(id) ON DELETE RESTRICT,
  revoked_at BIGINT,
  FOREIGN KEY (policy_id, project_id) REFERENCES iam_authz_policy(id, project_id) ON DELETE RESTRICT,
  FOREIGN KEY (request_id, principal_id, project_id, policy_id, granted_by)
    REFERENCES iam_authz_binding_request(id, principal_id, project_id, policy_id, reviewer_id) ON DELETE RESTRICT,
  CHECK ((role_id IS NULL) <> (policy_id IS NULL)),
  FOREIGN KEY (request_id, principal_id, project_id, role_id, granted_by)
    REFERENCES iam_authz_binding_request(id, principal_id, project_id, role_id, reviewer_id) ON DELETE RESTRICT,
  CHECK (expires_at IS NULL OR expires_at > valid_from),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX IF NOT EXISTS idx_iam_authz_binding_active
  ON iam_authz_binding(principal_id, project_id, policy_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_authz_binding_permanent
  ON iam_authz_binding(principal_id, project_id, policy_id, (COALESCE(resource_urn, ''))) WHERE revoked_at IS NULL AND expires_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_iam_authz_binding_active_role
  ON iam_authz_binding(principal_id, project_id, role_id) WHERE revoked_at IS NULL AND role_id IS NOT NULL;

-- Dynamic federation registrations. Protocol configuration contains secret references.
CREATE TABLE IF NOT EXISTS iam_authn_federation_provider (
    id UUID PRIMARY KEY CHECK ((get_byte(uuid_send(id), 6) >> 4) = 7 AND (get_byte(uuid_send(id), 8) & 192) = 128),
    name TEXT NOT NULL UNIQUE CHECK (TRIM(name) <> ''),
    tenant_id TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK (protocol IN ('oidc', 'saml2', 'oauth2')),
    enabled BOOLEAN NOT NULL,
    email_domain TEXT NOT NULL CHECK (email_domain = lower(trim(email_domain)) AND email_domain <> ''),
    display_name TEXT NOT NULL CHECK (TRIM(display_name) <> ''),
    config_json JSONB NOT NULL CHECK (jsonb_typeof(config_json) = 'object'),
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL CHECK (updated_at >= created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_iam_federation_provider_email_domain
    ON iam_authn_federation_provider(email_domain);
CREATE INDEX IF NOT EXISTS idx_iam_federation_provider_tenant_protocol
    ON iam_authn_federation_provider(tenant_id, protocol);
CREATE INDEX IF NOT EXISTS idx_iam_federation_provider_enabled
    ON iam_authn_federation_provider(enabled);

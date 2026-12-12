-- Politiques d'autorisation.
-- `definition` stockee opaque (non interpretee), metadonnees structurees
-- (code, nom, etat, priorite, portee). Portee unique: scope_id nul pour PLATFORM.
-- Aucune suppression physique: etat DRAFT/ACTIVE/INACTIVE. Une migration par evolution, jamais reecrite.

CREATE TABLE authorization_policy (
  id          UUID         NOT NULL,
  code        VARCHAR(128) NOT NULL,
  name        VARCHAR(128) NOT NULL,
  description VARCHAR(1024),
  definition  TEXT,
  priority    INTEGER      NOT NULL DEFAULT 0,
  scope_type  VARCHAR(16)  NOT NULL DEFAULT 'PLATFORM',
  scope_id    VARCHAR(128),
  state       VARCHAR(16)  NOT NULL DEFAULT 'DRAFT',
  version     BIGINT       NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ  NOT NULL,
  updated_at  TIMESTAMPTZ  NOT NULL,
  CONSTRAINT pk_authorization_policy PRIMARY KEY (id),
  CONSTRAINT uq_authorization_policy_code UNIQUE (code),
  CONSTRAINT ck_authorization_policy_scope_type
    CHECK (scope_type IN ('PLATFORM', 'ORGANIZATION', 'PROJECT')),
  CONSTRAINT ck_authorization_policy_state
    CHECK (state IN ('DRAFT', 'ACTIVE', 'INACTIVE')),
  CONSTRAINT ck_authorization_policy_scope_id
    CHECK ((scope_type = 'PLATFORM' AND scope_id IS NULL)
        OR (scope_type <> 'PLATFORM' AND scope_id IS NOT NULL))
);

CREATE INDEX ix_authorization_policy_state ON authorization_policy (state);
CREATE INDEX ix_authorization_policy_scope ON authorization_policy (scope_type, scope_id);

-- S6 (policy) : politiques d'autorisation (SEC-F-020, SEC-F-019, PRD §14 « authorization_policy »).
-- Nom de table aligne sur le nom logique du PRD §14 et la table voisine `authorization_decision_audit` (C9).
-- Modele S6 (DEC-POLICY-01/03) : `definition` opaque (non interpretee), metadonnees structurees
-- (code, nom, etat, priorite, portee). Portee unique (OPEN-SEC-05) : scope_id nul pour PLATFORM.
-- Aucune suppression physique (R21) : etat DRAFT/ACTIVE/INACTIVE. Une migration par evolution, jamais reecrite (R22).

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

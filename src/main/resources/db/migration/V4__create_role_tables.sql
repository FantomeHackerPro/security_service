-- S3 (role) : roles ASPEN et association role ↔ permission (SEC-F-001, SEC-F-003, PRD §14).
-- Prefixe de table `security_` confirme (C9). Aucune suppression physique (R21) : etat ACTIVE/INACTIVE.
-- La portee eventuelle du role (PRD §14) est differee a l'arbitrage du modele de portees (OPEN-SEC-05).
-- Une migration par evolution, jamais reecrite (R22).

CREATE TABLE security_role (
  id          UUID         NOT NULL,
  code        VARCHAR(128) NOT NULL,
  name        VARCHAR(128) NOT NULL,
  description VARCHAR(1024),
  state       VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  version     BIGINT       NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ  NOT NULL,
  updated_at  TIMESTAMPTZ  NOT NULL,
  CONSTRAINT pk_security_role PRIMARY KEY (id),
  CONSTRAINT uq_security_role_code UNIQUE (code),
  CONSTRAINT ck_security_role_state CHECK (state IN ('ACTIVE', 'INACTIVE'))
);

CREATE INDEX ix_security_role_state ON security_role (state);

CREATE TABLE security_role_permission (
  id            UUID        NOT NULL,
  role_id       UUID        NOT NULL,
  permission_id UUID        NOT NULL,
  granted_by    VARCHAR(128),
  granted_at    TIMESTAMPTZ NOT NULL,
  CONSTRAINT pk_security_role_permission PRIMARY KEY (id),
  CONSTRAINT uq_security_role_permission UNIQUE (role_id, permission_id),
  CONSTRAINT fk_security_role_permission_role
    FOREIGN KEY (role_id) REFERENCES security_role (id),
  CONSTRAINT fk_security_role_permission_permission
    FOREIGN KEY (permission_id) REFERENCES security_permission (id)
);

CREATE INDEX ix_security_role_permission_role ON security_role_permission (role_id);
CREATE INDEX ix_security_role_permission_permission ON security_role_permission (permission_id);

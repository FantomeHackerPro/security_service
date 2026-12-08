-- S2 (permission) : catalogue versionne des permissions atomiques (SEC-F-002, PRD §10/§14).
-- Prefixe de table `security_` confirme (C9). Aucune suppression physique (R21) : etat ACTIVE/INACTIVE.
-- `owner_only` : marquage en base du caractere Owner-only (OPEN-SEC-02, DEC-ARB-02).
-- Une migration par evolution, jamais reecrite (R22).

CREATE TABLE security_permission (
  id          UUID         NOT NULL,
  code        VARCHAR(128) NOT NULL,
  domain      VARCHAR(64)  NOT NULL,
  action      VARCHAR(64)  NOT NULL,
  resource    VARCHAR(128),
  description VARCHAR(1024),
  criticality VARCHAR(16)  NOT NULL,
  owner_only  BOOLEAN      NOT NULL DEFAULT FALSE,
  state       VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  version     BIGINT       NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ  NOT NULL,
  updated_at  TIMESTAMPTZ  NOT NULL,
  CONSTRAINT pk_security_permission PRIMARY KEY (id),
  CONSTRAINT uq_security_permission_code UNIQUE (code),
  CONSTRAINT ck_security_permission_criticality
    CHECK (criticality IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  CONSTRAINT ck_security_permission_state
    CHECK (state IN ('ACTIVE', 'INACTIVE'))
);

CREATE INDEX ix_security_permission_domain ON security_permission (domain);
CREATE INDEX ix_security_permission_state ON security_permission (state);
CREATE INDEX ix_security_permission_domain_state ON security_permission (domain, state);

-- S1 (audit) : historique des changements de droits et audit des decisions (SEC-F-014, SEC-F-015,
-- SEC-NF-008). Prefixe de table `security_` confirme (contradiction C9, DECISIONS.md).
-- Lignes append-only : aucune contrainte de version, aucune mise a jour attendue.

CREATE TABLE security_change_audit (
  id             UUID         NOT NULL,
  change_type    VARCHAR(32)  NOT NULL,
  target_type    VARCHAR(32)  NOT NULL,
  target_id      VARCHAR(128),
  scope_type     VARCHAR(32),
  scope_id       VARCHAR(128),
  actor_id       VARCHAR(128) NOT NULL,
  client_service VARCHAR(128),
  before_state   TEXT,
  after_state    TEXT,
  correlation_id VARCHAR(64),
  occurred_at    TIMESTAMPTZ  NOT NULL,
  CONSTRAINT pk_security_change_audit PRIMARY KEY (id),
  CONSTRAINT ck_security_change_audit_change_type
    CHECK (change_type IN ('CREATION', 'UPDATE', 'ASSIGNMENT', 'REVOCATION', 'DEACTIVATION')),
  CONSTRAINT ck_security_change_audit_target_type
    CHECK (target_type IN ('ROLE', 'PERMISSION', 'POLICY', 'ASSIGNMENT', 'SUBJECT')),
  CONSTRAINT ck_security_change_audit_scope_type
    CHECK (scope_type IS NULL OR scope_type IN ('PLATFORM', 'ORGANIZATION', 'PROJECT'))
);

CREATE INDEX ix_security_change_audit_actor_id ON security_change_audit (actor_id);
CREATE INDEX ix_security_change_audit_target ON security_change_audit (target_type, target_id);
CREATE INDEX ix_security_change_audit_occurred_at ON security_change_audit (occurred_at);

CREATE TABLE authorization_decision_audit (
  id             UUID         NOT NULL,
  decision_id    VARCHAR(64),
  actor_id       VARCHAR(128) NOT NULL,
  client_service VARCHAR(128),
  action         VARCHAR(128) NOT NULL,
  resource_type  VARCHAR(64),
  resource_id    VARCHAR(128),
  scope_type     VARCHAR(32),
  scope_id       VARCHAR(128),
  decision       VARCHAR(8)   NOT NULL,
  reason_code    VARCHAR(64)  NOT NULL,
  policy_version VARCHAR(32),
  correlation_id VARCHAR(64),
  evaluated_at   TIMESTAMPTZ  NOT NULL,
  CONSTRAINT pk_authorization_decision_audit PRIMARY KEY (id),
  CONSTRAINT ck_authorization_decision_audit_decision
    CHECK (decision IN ('ALLOW', 'DENY')),
  CONSTRAINT ck_authorization_decision_audit_scope_type
    CHECK (scope_type IS NULL OR scope_type IN ('PLATFORM', 'ORGANIZATION', 'PROJECT'))
);

CREATE INDEX ix_authorization_decision_audit_actor_id
  ON authorization_decision_audit (actor_id);
CREATE INDEX ix_authorization_decision_audit_evaluated_at
  ON authorization_decision_audit (evaluated_at);
CREATE INDEX ix_authorization_decision_audit_decision
  ON authorization_decision_audit (decision);
CREATE INDEX ix_authorization_decision_audit_correlation_id
  ON authorization_decision_audit (correlation_id);

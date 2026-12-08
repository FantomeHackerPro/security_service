-- S4 (assignment) : affectation d'un role a un acteur dans une portee (SEC-F-004, SEC-F-005, PRD §14).
-- Prefixe de table `security_` confirme (C9). Aucune suppression physique (R21) : etat ACTIVE/INACTIVE.
-- Portee unique par affectation (OPEN-SEC-05, option 1) : scope_id nul pour PLATFORM, obligatoire sinon.
-- L'acteur et la portee sont des references logiques externes (aucune FK vers identity_db/project_db).
-- Une migration par evolution, jamais reecrite (R22).

CREATE TABLE security_subject_role_assignment (
  id          UUID         NOT NULL,
  subject_id  VARCHAR(128) NOT NULL,
  role_id     UUID         NOT NULL,
  scope_type  VARCHAR(16)  NOT NULL,
  scope_id    VARCHAR(128),
  state       VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  valid_from  TIMESTAMPTZ,
  valid_until TIMESTAMPTZ,
  granted_by  VARCHAR(128),
  granted_at  TIMESTAMPTZ  NOT NULL,
  version     BIGINT       NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ  NOT NULL,
  updated_at  TIMESTAMPTZ  NOT NULL,
  CONSTRAINT pk_security_subject_role_assignment PRIMARY KEY (id),
  CONSTRAINT fk_security_subject_role_assignment_role
    FOREIGN KEY (role_id) REFERENCES security_role (id),
  CONSTRAINT ck_security_subject_role_assignment_scope_type
    CHECK (scope_type IN ('PLATFORM', 'ORGANIZATION', 'PROJECT')),
  CONSTRAINT ck_security_subject_role_assignment_state
    CHECK (state IN ('ACTIVE', 'INACTIVE')),
  CONSTRAINT ck_security_subject_role_assignment_scope_id
    CHECK ((scope_type = 'PLATFORM' AND scope_id IS NULL)
        OR (scope_type <> 'PLATFORM' AND scope_id IS NOT NULL))
);

-- Idempotence (R14) : unicite (acteur, role, portee). Index fonctionnel car `scope_id` est
-- nullable pour PLATFORM (une contrainte UNIQUE classique traiterait deux NULL comme distincts).
CREATE UNIQUE INDEX uq_security_subject_role_assignment
  ON security_subject_role_assignment (subject_id, role_id, scope_type, COALESCE(scope_id, ''));

CREATE INDEX ix_security_subject_role_assignment_subject
  ON security_subject_role_assignment (subject_id);
CREATE INDEX ix_security_subject_role_assignment_scope
  ON security_subject_role_assignment (scope_type, scope_id);
CREATE INDEX ix_security_subject_role_assignment_role
  ON security_subject_role_assignment (role_id);
CREATE INDEX ix_security_subject_role_assignment_state
  ON security_subject_role_assignment (state);

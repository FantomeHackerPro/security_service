-- Completion du catalogue : codes alignes sur les autorites @PreAuthorize des endpoints
-- d'administration (security.<module>.<action>), afin que le claim JWT `permissions`
-- puisse les satisfaire apres republication par Identity.
-- `owner_only` sur les actions de gestion sensibles, coherent avec security.role.manage
-- et security.permission.assign (V3).

INSERT INTO security_permission
  (id, code, domain, action, resource, description, criticality, owner_only, state, version,
   created_at, updated_at)
VALUES
  (gen_random_uuid(), 'security.assignment.read', 'identity', 'read', 'security.assignment', 'Consulter les affectations de roles', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.assignment.manage', 'identity', 'manage', 'security.assignment', 'Gerer les affectations de roles', 'CRITICAL', TRUE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.audit.read', 'identity', 'read', 'security.audit', 'Consulter le journal d''audit', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.decision.evaluate', 'identity', 'evaluate', 'security.decision', 'Evaluer une decision d''autorisation', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.permission.read', 'identity', 'read', 'security.permission', 'Consulter le catalogue de permissions', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.permission.manage', 'identity', 'manage', 'security.permission', 'Gerer le catalogue de permissions', 'HIGH', TRUE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.policy.read', 'identity', 'read', 'security.policy', 'Consulter les politiques d''autorisation', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.policy.manage', 'identity', 'manage', 'security.policy', 'Gerer les politiques d''autorisation', 'HIGH', TRUE, 'ACTIVE', 0, now(), now());

-- Alignement catalogue permissions : codes d'action emis par identity-service
-- (PermissionCode module Identity, @PreAuthorize hasPermission) mais absents des seeds
-- V3/V7/V8. Sans ces entrees, les endpoints admin identity retournent UNKNOWN_ACTION -> DENY
-- (GAP-CONTRACT-01, complement V8 qui ne couvrait que project-management-service).
-- Marquage owner_only/criticite provisoire, coherent avec V3/V8 ; a affiner avec le
-- referentiel des permissions.

INSERT INTO security_permission
  (id, code, domain, action, resource, description, criticality, owner_only, state, version,
   created_at, updated_at)
VALUES
  (gen_random_uuid(), 'identity.create', 'identity', 'create', 'identity', 'identity/identity - create', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.list', 'identity', 'list', 'identity', 'identity/identity - list', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.suspend', 'identity', 'suspend', 'identity', 'identity/identity - suspend', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.enable', 'identity', 'enable', 'identity', 'identity/identity - enable', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.disable', 'identity', 'disable', 'identity', 'identity/identity - disable', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.delete', 'identity', 'delete', 'identity', 'identity/identity - delete', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.operation.read', 'identity', 'read', 'identity.operation', 'identity/identity.operation - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.operation.retry', 'identity', 'retry', 'identity.operation', 'identity/identity.operation - retry', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.reconciliation.read', 'identity', 'read', 'identity.reconciliation', 'identity/identity.reconciliation - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.reconciliation.run', 'identity', 'run', 'identity.reconciliation', 'identity/identity.reconciliation - run', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'identity.reconciliation.resolve', 'identity', 'resolve', 'identity.reconciliation', 'identity/identity.reconciliation - resolve', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now());

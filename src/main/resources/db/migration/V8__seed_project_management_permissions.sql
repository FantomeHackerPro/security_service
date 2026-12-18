-- Alignement catalogue permissions : codes d'action effectivement emis par
-- project-management-service (requireAuthorized/requirePermission) mais absents
-- des seeds V3/V7. Sans ces entrees, toute operation PM protegee retourne
-- UNKNOWN_ACTION -> DENY (GAP-CONTRACT-01, preuve EV-L5-007).
-- Marquage owner_only/criticite provisoire, coherent avec V3 ; a affiner avec
-- le referentiel des permissions.

INSERT INTO security_permission
  (id, code, domain, action, resource, description, criticality, owner_only, state, version,
   created_at, updated_at)
VALUES
  (gen_random_uuid(), 'execution.progress.read', 'execution', 'read', 'execution.progress', 'execution/execution.progress - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'execution.update.create', 'execution', 'create', 'execution.update', 'execution/execution.update - create', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'execution.variance.read', 'execution', 'read', 'execution.variance', 'execution/execution.variance - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'finance.budget.manage', 'finance', 'manage', 'finance.budget', 'finance/finance.budget - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'finance.cost.manage', 'finance', 'manage', 'finance.cost', 'finance/finance.cost - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'finance.variance.read', 'finance', 'read', 'finance.variance', 'finance/finance.variance - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.create', 'organization', 'create', 'organization', 'organization/organization - create', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.invitation.create', 'organization', 'create', 'organization.invitation', 'organization/organization.invitation - create', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.invitation.read', 'organization', 'read', 'organization.invitation', 'organization/organization.invitation - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.invitation.respond', 'organization', 'respond', 'organization.invitation', 'organization/organization.invitation - respond', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.membership.manage', 'organization', 'manage', 'organization.membership', 'organization/organization.membership - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.membership.read', 'organization', 'read', 'organization.membership', 'organization/organization.membership - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.permission.manage', 'organization', 'manage', 'organization.permission', 'organization/organization.permission - manage', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.permission.read', 'organization', 'read', 'organization.permission', 'organization/organization.permission - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'planning.baseline.approve', 'planning', 'approve', 'planning.baseline', 'planning/planning.baseline - approve', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'planning.baseline.manage', 'planning', 'manage', 'planning.baseline', 'planning/planning.baseline - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'planning.calendar.manage', 'planning', 'manage', 'planning.calendar', 'planning/planning.calendar - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'planning.constraint.manage', 'planning', 'manage', 'planning.constraint', 'planning/planning.constraint - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'planning.dependency.manage', 'planning', 'manage', 'planning.dependency', 'planning/planning.dependency - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'planning.schedule.recalculate', 'planning', 'recalculate', 'planning.schedule', 'planning/planning.schedule - recalculate', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.membership.manage', 'project', 'manage', 'project.membership', 'project/project.membership - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.membership.read', 'project', 'read', 'project.membership', 'project/project.membership - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.restore', 'project', 'restore', 'project', 'project/project - restore', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'reporting.export', 'reporting', 'export', 'reporting', 'reporting/reporting - export', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'reporting.read', 'reporting', 'read', 'reporting', 'reporting/reporting - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.assignment.manage', 'resource', 'manage', 'resource.assignment', 'resource/resource.assignment - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.load.read', 'resource', 'read', 'resource.load', 'resource/resource.load - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.manage', 'resource', 'manage', 'resource', 'resource/resource - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.overload.approve', 'resource', 'approve', 'resource.overload', 'resource/resource.overload - approve', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'wbs.item.create', 'wbs', 'create', 'wbs.item', 'wbs/wbs.item - create', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'wbs.item.delete', 'wbs', 'delete', 'wbs.item', 'wbs/wbs.item - delete', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'wbs.item.move', 'wbs', 'move', 'wbs.item', 'wbs/wbs.item - move', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'wbs.item.read', 'wbs', 'read', 'wbs.item', 'wbs/wbs.item - read', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'wbs.item.update', 'wbs', 'update', 'wbs.item', 'wbs/wbs.item - update', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'wbs.milestone.manage', 'wbs', 'manage', 'wbs.milestone', 'wbs/wbs.milestone - manage', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now());

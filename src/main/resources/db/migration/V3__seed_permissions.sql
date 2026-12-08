-- S2 (permission) : seed du catalogue initial de permissions derive du PRD §10 (SEC-F-002).
-- Seed minimal + extension progressive (OPEN-SEC-01, option 3). Les revisions ulterieures passent par
-- de nouvelles migrations. Le marquage `owner_only` est provisoire, deduit du PRD §11 (OPEN-SEC-02).

INSERT INTO security_permission
  (id, code, domain, action, resource, description, criticality, owner_only, state, version,
   created_at, updated_at)
VALUES
  -- Organisation
  (gen_random_uuid(), 'organization.read', 'organization', 'read', 'organization', 'Consulter les informations de l''organisation', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.update', 'organization', 'update', 'organization', 'Modifier les informations de l''organisation', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.delete', 'organization', 'delete', 'organization', 'Supprimer l''organisation', 'HIGH', TRUE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.members.manage', 'organization', 'manage', 'organization.members', 'Gerer les membres de l''organisation', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'organization.admin.delegate', 'organization', 'delegate', 'organization.admin', 'Deleguer des privileges d''administration d''organisation', 'CRITICAL', TRUE, 'ACTIVE', 0, now(), now()),
  -- Projet
  (gen_random_uuid(), 'project.create', 'project', 'create', 'project', 'Creer un projet', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.read', 'project', 'read', 'project', 'Consulter un projet', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.update', 'project', 'update', 'project', 'Modifier un projet', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.delete', 'project', 'delete', 'project', 'Supprimer un projet', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.archive', 'project', 'archive', 'project', 'Archiver un projet', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'project.members.manage', 'project', 'manage', 'project.members', 'Gerer les membres d''un projet', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  -- Planning
  (gen_random_uuid(), 'activity.create', 'planning', 'create', 'activity', 'Creer une activite', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'activity.read', 'planning', 'read', 'activity', 'Consulter une activite', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'activity.update', 'planning', 'update', 'activity', 'Modifier une activite', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'activity.delete', 'planning', 'delete', 'activity', 'Supprimer une activite', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'dependency.manage', 'planning', 'manage', 'dependency', 'Gerer les dependances entre activites', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'calendar.manage', 'planning', 'manage', 'calendar', 'Gerer le calendrier', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  -- Ressources
  (gen_random_uuid(), 'resource.create', 'resource', 'create', 'resource', 'Creer une ressource', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.read', 'resource', 'read', 'resource', 'Consulter une ressource', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.update', 'resource', 'update', 'resource', 'Modifier une ressource', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.assign', 'resource', 'assign', 'resource', 'Affecter une ressource', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'resource.unassign', 'resource', 'unassign', 'resource', 'Retirer une affectation de ressource', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  -- Finances
  (gen_random_uuid(), 'budget.read', 'finance', 'read', 'budget', 'Consulter un budget', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'budget.manage', 'finance', 'manage', 'budget', 'Gerer un budget', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'cost.read', 'finance', 'read', 'cost', 'Consulter les couts', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'cost.manage', 'finance', 'manage', 'cost', 'Gerer les couts', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  -- Execution
  (gen_random_uuid(), 'execution.read', 'execution', 'read', 'execution', 'Consulter l''execution', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'execution.update', 'execution', 'update', 'execution', 'Modifier l''execution', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'progress.update', 'execution', 'update', 'progress', 'Mettre a jour l''avancement', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'issue.manage', 'execution', 'manage', 'issue', 'Gerer les incidents', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  -- Reporting
  (gen_random_uuid(), 'report.read', 'reporting', 'read', 'report', 'Consulter un rapport', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'report.create', 'reporting', 'create', 'report', 'Creer un rapport', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'report.export', 'reporting', 'export', 'report', 'Exporter un rapport', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'report.share', 'reporting', 'share', 'report', 'Partager un rapport', 'MEDIUM', FALSE, 'ACTIVE', 0, now(), now()),
  -- Identite et administration
  (gen_random_uuid(), 'identity.read', 'identity', 'read', 'identity', 'Consulter l''identite', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'account.manage', 'identity', 'manage', 'account', 'Gerer les comptes', 'HIGH', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.role.read', 'identity', 'read', 'security.role', 'Consulter les roles de securite', 'LOW', FALSE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.role.manage', 'identity', 'manage', 'security.role', 'Gerer les roles de securite', 'CRITICAL', TRUE, 'ACTIVE', 0, now(), now()),
  (gen_random_uuid(), 'security.permission.assign', 'identity', 'assign', 'security.permission', 'Attribuer des permissions de securite', 'CRITICAL', TRUE, 'ACTIVE', 0, now(), now());

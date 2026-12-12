package fr.ece.security_service.role.services;

import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.role.dtos.request.RoleCreateRequest;
import fr.ece.security_service.role.dtos.request.RoleUpdateRequest;
import fr.ece.security_service.role.dtos.response.RolePermissionsResponse;
import fr.ece.security_service.role.dtos.response.RoleResponse;
import fr.ece.security_service.role.entities.RoleState;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Contrat du module role. L'acteur auteur de chaque mutation est journalise dans l'audit via
 * l'interface {@code AuditService}; la resolution des permissions passe par l'interface {@code
 * PermissionService}. Le controle des privileges de l'acteur lors de l'association est realise par
 * le module assignment.
 */
public interface RoleService {

  /** Cree un role (code unique); journalise la creation. */
  RoleResponse create(RoleCreateRequest request, String actorId);

  /** Liste paginee et bornee, filtrable par etat. */
  PagedResponse<RoleResponse> findAll(int page, int size, RoleState state);

  /** Consulte un role; ressource inconnue -> 404. */
  RoleResponse findById(UUID id);

  /** Resout un role par son code fonctionnel stable; code inconnu -> 404. */
  RoleResponse findByCode(String code);

  /** Resout plusieurs roles par identifiant; identifiants inconnus ignores. */
  List<RoleResponse> findAllByIds(Collection<UUID> ids);

  /** Modifie un role existant; journalise l'avant/apres. */
  RoleResponse update(UUID id, RoleUpdateRequest request, String actorId);

  /** Active ou desactive un role; journalise le changement d'etat. */
  RoleResponse changeState(UUID id, RoleState state, String actorId);

  /** Liste les permissions associees a un role. */
  RolePermissionsResponse findPermissions(UUID id);

  /**
   * Codes de permissions portes par plusieurs roles, en une requete. Support des droits effectifs:
   * les roles sans permission ont une liste vide.
   */
  Map<UUID, List<String>> findPermissionCodesByRoleIds(Collection<UUID> roleIds);

  /** Associe une permission (par code) a un role; idempotent. */
  RolePermissionsResponse grantPermission(UUID id, String permissionCode, String actorId);

  /** Retire une permission (par code) d'un role; idempotent. */
  RolePermissionsResponse revokePermission(UUID id, String permissionCode, String actorId);
}

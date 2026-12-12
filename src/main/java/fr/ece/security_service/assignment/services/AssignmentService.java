package fr.ece.security_service.assignment.services;

import fr.ece.security_service.assignment.dtos.request.RoleAssignmentCreateRequest;
import fr.ece.security_service.assignment.dtos.response.AssignmentResponse;
import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.ScopeType;
import java.util.UUID;

/**
 * Contrat du module assignment. Les mutations sont journalisees via l'interface {@code
 * AuditService}; la resolution des roles et de leurs permissions passe par l'interface {@code
 * RoleService}. L'anti-escalade et la protection Owner reposent sur les droits effectifs de
 * l'acteur (regle de sous-ensemble).
 */
public interface AssignmentService {

  /**
   * Affecte un role (par code) a un acteur dans une portee; idempotent. Refuse si l'acteur ne
   * detient pas toutes les permissions du role dans la portee visee.
   */
  AssignmentResponse create(RoleAssignmentCreateRequest request, String actorId);

  /** Liste paginee et bornee, filtrable. */
  PagedResponse<AssignmentResponse> findAll(
      int page,
      int size,
      String subjectId,
      ScopeType scopeType,
      String scopeId,
      AssignmentState state);

  /** Consulte une affectation; ressource inconnue -> 404. */
  AssignmentResponse findById(UUID id);

  /**
   * Active ou desactive une affectation; journalise le changement d'etat. Refuse si l'acteur ne
   * detient pas les permissions du role (protection Owner).
   */
  AssignmentResponse changeState(UUID id, AssignmentState state, String actorId);

  /** Droits effectifs d'un acteur dans une portee (roles + permissions). */
  SubjectEffectiveRightsResponse effectiveRights(
      String subjectId, ScopeType scopeType, String scopeId);

  /**
   * Identifiants des sujets ayant au moins une affectation active du role donne (toutes portees).
   */
  java.util.List<String> findActiveSubjectIdsByRoleId(UUID roleId);

  /** Identifiants distincts des sujets ayant au moins une affectation active (toutes portees). */
  java.util.List<String> findAllActiveSubjectIds();
}

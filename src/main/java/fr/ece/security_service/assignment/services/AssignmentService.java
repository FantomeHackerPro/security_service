package fr.ece.security_service.assignment.services;

import fr.ece.security_service.assignment.dtos.request.RoleAssignmentCreateRequest;
import fr.ece.security_service.assignment.dtos.response.AssignmentResponse;
import fr.ece.security_service.assignment.dtos.response.SubjectEffectiveRightsResponse;
import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.ScopeType;
import java.util.UUID;

/**
 * Contrat du module assignment (SEC-F-004, SEC-F-005, SEC-F-013, SEC-F-016, SEC-F-018). Les
 * mutations sont journalisees (SEC-F-014, SEC-NF-008) via l'interface {@code AuditService} (R5) ;
 * la resolution des roles et de leurs permissions passe par l'interface {@code RoleService} (R5).
 * L'anti-escalade (SEC-F-016) et la protection Owner (SEC-F-010) reposent sur les droits effectifs
 * de l'acteur (regle de sous-ensemble, decision S4).
 */
public interface AssignmentService {

  /**
   * Affecte un role (par code) a un acteur dans une portee ; idempotent (R14). Refuse (403) si
   * l'acteur ne detient pas toutes les permissions du role dans la portee visee (SEC-F-016,
   * SEC-F-010).
   */
  AssignmentResponse create(RoleAssignmentCreateRequest request, String actorId);

  /** Liste paginee et bornee, filtrable (R9). */
  PagedResponse<AssignmentResponse> findAll(
      int page,
      int size,
      String subjectId,
      ScopeType scopeType,
      String scopeId,
      AssignmentState state);

  /** Consulte une affectation ; ressource inconnue -> 404 (R15). */
  AssignmentResponse findById(UUID id);

  /**
   * Active ou desactive une affectation (R21) ; journalise le changement d'etat. Refuse (403) si
   * l'acteur ne detient pas les permissions du role (protection Owner, SEC-F-010).
   */
  AssignmentResponse changeState(UUID id, AssignmentState state, String actorId);

  /** Droits effectifs d'un acteur dans une portee (roles + permissions, SEC-F-013). */
  SubjectEffectiveRightsResponse effectiveRights(
      String subjectId, ScopeType scopeType, String scopeId);
}

package fr.ece.security_service.policy.services;

import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.policy.dtos.request.PolicyCreateRequest;
import fr.ece.security_service.policy.dtos.request.PolicyUpdateRequest;
import fr.ece.security_service.policy.dtos.response.PolicyResponse;
import fr.ece.security_service.policy.entities.PolicyState;
import java.util.UUID;

/**
 * Contrat du module policy (SEC-F-020, SEC-F-019). Administration (creation, modification,
 * activation/desactivation, versionnement) des politiques. Aucun moteur d'evaluation n'est expose
 * en S6 (DEC-POLICY-02) : les politiques ne sont pas consommees par le module decision. L'acteur
 * auteur de chaque mutation est journalise dans l'audit (SEC-F-019, SEC-NF-008) via l'interface
 * {@code AuditService} (R5).
 */
public interface PolicyService {

  /** Cree une politique (code unique), a l'etat {@code DRAFT} ; journalise la creation. */
  PolicyResponse create(PolicyCreateRequest request, String actorId);

  /** Liste paginee et bornee, filtrable par etat (R9). */
  PagedResponse<PolicyResponse> findAll(int page, int size, PolicyState state);

  /** Consulte une politique ; ressource inconnue -> 404 (R15). */
  PolicyResponse findById(UUID id);

  /** Modifie une politique existante ; journalise l'avant/apres. */
  PolicyResponse update(UUID id, PolicyUpdateRequest request, String actorId);

  /** Active, desactive ou repasse en brouillon (R21) ; journalise le changement d'etat. */
  PolicyResponse changeState(UUID id, PolicyState state, String actorId);
}

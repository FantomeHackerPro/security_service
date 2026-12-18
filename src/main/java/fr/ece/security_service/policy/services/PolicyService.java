package fr.ece.security_service.policy.services;

import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.policy.dtos.request.PolicyCreateRequest;
import fr.ece.security_service.policy.dtos.request.PolicyUpdateRequest;
import fr.ece.security_service.policy.dtos.response.PolicyResponse;
import fr.ece.security_service.policy.entities.PolicyState;
import java.util.UUID;

/**
 * Contrat du module policy. Administration (creation, modification, activation/desactivation,
 * versionnement) des politiques. Aucun moteur d'evaluation n'est expose en: les politiques ne sont
 * pas consommees par le module decision. L'acteur auteur de chaque mutation est journalise dans
 * l'audit via l'interface {@code AuditService}.
 */
public interface PolicyService {

  /** Cree une politique (code unique), a l'etat {@code DRAFT}; journalise la creation. */
  PolicyResponse create(PolicyCreateRequest request, String actorId);

  /** Liste paginee et bornee, filtrable par etat. */
  PagedResponse<PolicyResponse> findAll(int page, int size, PolicyState state);

  /** Consulte une politique; ressource inconnue -> 404. */
  PolicyResponse findById(UUID id);

  /** Modifie une politique existante; journalise l'avant/apres. */
  PolicyResponse update(UUID id, PolicyUpdateRequest request, String actorId);

  /** Active, desactive ou repasse en brouillon; journalise le changement d'etat. */
  PolicyResponse changeState(UUID id, PolicyState state, String actorId);
}

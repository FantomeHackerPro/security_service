package fr.ece.security_service.permission.services;

import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.permission.dtos.request.PermissionCreateRequest;
import fr.ece.security_service.permission.dtos.request.PermissionUpdateRequest;
import fr.ece.security_service.permission.dtos.response.PermissionResponse;
import fr.ece.security_service.permission.entities.PermissionState;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/**
 * Contrat du module permission (SEC-F-002). Le catalogue est administre par API ; l'acteur auteur
 * de chaque modification est journalise dans l'audit (SEC-F-019, SEC-NF-008) via l'interface {@code
 * AuditService} (R5).
 */
public interface PermissionService {

  /** Cree une permission (code unique) ; journalise la creation. */
  PermissionResponse create(PermissionCreateRequest request, String actorId);

  /** Liste paginee et bornee, filtrable par domaine et etat (R9). */
  PagedResponse<PermissionResponse> findAll(
      int page, int size, String domain, PermissionState state);

  /** Consulte une permission ; ressource inconnue -> 404 (R15). */
  PermissionResponse findById(UUID id);

  /** Resout une permission par son code ; code inconnu -> 404 (R5, R15, SEC-F-003). */
  PermissionResponse findByCode(String code);

  /** Resout plusieurs permissions par identifiant ; identifiants inconnus ignores (R5). */
  List<PermissionResponse> findAllByIds(Collection<UUID> ids);

  /** Modifie une permission existante ; journalise l'avant/apres. */
  PermissionResponse update(UUID id, PermissionUpdateRequest request, String actorId);

  /** Active ou desactive une permission (R21) ; journalise le changement d'etat. */
  PermissionResponse changeState(UUID id, PermissionState state, String actorId);
}

package fr.ece.security_service.decision.services;

import fr.ece.security_service.decision.dtos.request.AuthorizationDecisionRequest;
import fr.ece.security_service.decision.dtos.response.AuthorizationDecisionResponse;

/**
 * Contrat du module decision (SEC-F-006, SEC-F-007, SEC-F-008, SEC-F-017, SEC-F-021, SEC-F-022).
 * Chaque decision est deterministe, fail-closed et journalisee (SEC-F-015) via l'interface {@code
 * AuditService}. La resolution des droits effectifs passe par l'interface {@code AssignmentService}
 * et celle des actions par {@code PermissionService} (R5) ; l'identite du service appelant et le
 * statut du compte sont derives de l'authentification, jamais du corps (R18).
 */
public interface AuthorizationDecisionService {

  /**
   * Evalue une demande de decision. Une demande invalide, une portee incoherente, une action
   * inconnue, un compte non confirmable ou une permission absente conduisent a {@code DENY} :
   * jamais a {@code ALLOW} (SEC-F-007, SEC-NF-003).
   *
   * @param request demande de decision (acteur, action, ressource, portee, contexte)
   * @param clientService identifiant technique du service appelant, derive du JWT (R18)
   * @param accountStatus valeur du claim de statut du compte, si transmise (SEC-F-021)
   * @return la decision ALLOW/DENY avec code de motif, identifiant et correlation
   */
  AuthorizationDecisionResponse evaluate(
      AuthorizationDecisionRequest request, String clientService, String accountStatus);
}

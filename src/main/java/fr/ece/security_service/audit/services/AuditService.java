package fr.ece.security_service.audit.services;

import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.dtos.response.AuthorizationDecisionAuditResponse;
import fr.ece.security_service.audit.dtos.response.SecurityChangeAuditResponse;
import fr.ece.security_service.common.dtos.response.PagedResponse;

/**
 * Contrat du module audit (SEC-F-014, SEC-F-015, SEC-NF-008). Les modules metier journalisent via
 * cette interface (R5) ; la consultation est bornee et controlee (R9, PRD §17).
 */
public interface AuditService {

  /** Journalise un changement de droits (creation, modification, affectation, revocation). */
  void recordChange(SecurityChangeAuditCommand command);

  /** Journalise une decision d'autorisation sensible, y compris les refus. */
  void recordDecision(AuthorizationDecisionAuditCommand command);

  /** Historique des changements, pagine et trie du plus recent au plus ancien. */
  PagedResponse<SecurityChangeAuditResponse> findChanges(int page, int size);

  /** Audit des decisions, pagine et trie du plus recent au plus ancien. */
  PagedResponse<AuthorizationDecisionAuditResponse> findDecisions(int page, int size);
}

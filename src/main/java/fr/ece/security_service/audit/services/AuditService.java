package fr.ece.security_service.audit.services;

import fr.ece.security_service.audit.dtos.request.AuthorizationDecisionAuditCommand;
import fr.ece.security_service.audit.dtos.request.SecurityChangeAuditCommand;
import fr.ece.security_service.audit.dtos.response.AuthorizationDecisionAuditResponse;
import fr.ece.security_service.audit.dtos.response.SecurityChangeAuditResponse;
import fr.ece.security_service.audit.dtos.response.SecuritySignalResponse;
import fr.ece.security_service.common.dtos.response.PagedResponse;
import fr.ece.security_service.enums.Decision;

/**
 * Contrat du module audit. Les modules metier journalisent via cette interface; la consultation est
 * bornee et controlee.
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

  /** Nombre de decisions journalisees pour un resultat donne (ALLOW/DENY). */
  long countDecisions(Decision decision);

  /**
   * Federation des signaux de securite existants (changements de droits et decisions), fusionnes en
   * un flux unique trie du plus recent au plus ancien, pagine et borne.
   */
  PagedResponse<SecuritySignalResponse> findSignals(int page, int size);
}

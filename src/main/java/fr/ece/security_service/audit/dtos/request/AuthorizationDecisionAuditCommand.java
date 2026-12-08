package fr.ece.security_service.audit.dtos.request;

import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;

/**
 * Commande interne de journalisation d'une decision d'autorisation (SEC-F-015). Emise par le module
 * de decision ; jamais exposee en HTTP. Aucun token, en-tete ni payload complet n'y transite (R33).
 */
public record AuthorizationDecisionAuditCommand(
    String decisionId,
    String actorId,
    String clientService,
    String action,
    String resourceType,
    String resourceId,
    ScopeType scopeType,
    String scopeId,
    Decision decision,
    String reasonCode,
    String policyVersion,
    String correlationId) {}

package fr.ece.security_service.audit.dtos.response;

import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import java.time.Instant;
import java.util.UUID;

/** Vue d'une ligne d'audit de decision. Aucun secret n'y figure. */
public record AuthorizationDecisionAuditResponse(
    UUID id,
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
    String correlationId,
    Instant evaluatedAt) {}

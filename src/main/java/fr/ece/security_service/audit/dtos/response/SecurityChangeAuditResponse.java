package fr.ece.security_service.audit.dtos.response;

import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.enums.ScopeType;
import java.time.Instant;
import java.util.UUID;

/** Vue expurgée d'une ligne d'historique des changements (SEC-F-014). */
public record SecurityChangeAuditResponse(
    UUID id,
    ChangeType changeType,
    AuditTargetType targetType,
    String targetId,
    ScopeType scopeType,
    String scopeId,
    String actorId,
    String clientService,
    String beforeState,
    String afterState,
    String correlationId,
    Instant occurredAt) {}

package fr.ece.security_service.audit.dtos.response;

import fr.ece.security_service.audit.entities.AuditTargetType;
import fr.ece.security_service.audit.entities.ChangeType;
import fr.ece.security_service.audit.entities.SecuritySignalType;
import fr.ece.security_service.enums.Decision;
import fr.ece.security_service.enums.ScopeType;
import java.time.Instant;
import java.util.UUID;

/**
 * Vue unifiee et expurgee d'un signal de securite federe. Les champs specifiques a une source
 * (changement de droits ou decision) sont nuls pour l'autre source. Aucun secret, token ni payload
 * complet n'y figure ({@code SEC-R05}).
 */
public record SecuritySignalResponse(
    SecuritySignalType signalType,
    UUID id,
    Instant occurredAt,
    String actorId,
    String clientService,
    ScopeType scopeType,
    String scopeId,
    ChangeType changeType,
    AuditTargetType targetType,
    String targetId,
    Decision decision,
    String reasonCode,
    String correlationId) {}

package fr.ece.security_service.assignment.dtos.response;

import fr.ece.security_service.assignment.entities.AssignmentState;
import fr.ece.security_service.enums.ScopeType;
import java.time.Instant;
import java.util.UUID;

/** Representation d'une affectation de role exposee par l'API (SEC-F-004). */
public record AssignmentResponse(
    UUID id,
    String subjectId,
    String roleCode,
    ScopeType scopeType,
    String scopeId,
    AssignmentState state,
    Instant validFrom,
    Instant validUntil,
    String grantedBy,
    Instant grantedAt,
    Long version,
    Instant createdAt,
    Instant updatedAt) {}

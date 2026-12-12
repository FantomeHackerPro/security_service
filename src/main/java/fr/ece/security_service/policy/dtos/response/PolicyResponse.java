package fr.ece.security_service.policy.dtos.response;

import fr.ece.security_service.enums.ScopeType;
import fr.ece.security_service.policy.entities.PolicyState;
import java.time.Instant;
import java.util.UUID;

/** Representation d'une politique exposee par l'API. */
public record PolicyResponse(
    UUID id,
    String code,
    String name,
    String description,
    String definition,
    int priority,
    ScopeType scopeType,
    String scopeId,
    PolicyState state,
    Long version,
    Instant createdAt,
    Instant updatedAt) {}

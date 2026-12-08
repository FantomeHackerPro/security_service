package fr.ece.security_service.permission.dtos.response;

import fr.ece.security_service.permission.entities.PermissionCriticality;
import fr.ece.security_service.permission.entities.PermissionState;
import java.time.Instant;
import java.util.UUID;

/** Vue d'une permission du catalogue (SEC-F-002). */
public record PermissionResponse(
    UUID id,
    String code,
    String domain,
    String action,
    String resource,
    String description,
    PermissionCriticality criticality,
    boolean ownerOnly,
    PermissionState state,
    Long version,
    Instant createdAt,
    Instant updatedAt) {}

package fr.ece.security_service.role.dtos.response;

import fr.ece.security_service.role.entities.RoleState;
import java.time.Instant;
import java.util.UUID;

/** Representation d'un role exposee par l'API (SEC-F-001). */
public record RoleResponse(
    UUID id,
    String code,
    String name,
    String description,
    RoleState state,
    Long version,
    Instant createdAt,
    Instant updatedAt) {}

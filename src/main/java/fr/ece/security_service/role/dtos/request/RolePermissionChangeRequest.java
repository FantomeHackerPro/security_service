package fr.ece.security_service.role.dtos.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Demande d'association d'une permission a un role. La permission est referencee par son code
 * fonctionnel stable; sa resolution passe par {@code PermissionService}.
 */
public record RolePermissionChangeRequest(@NotBlank @Size(max = 128) String permissionCode) {}

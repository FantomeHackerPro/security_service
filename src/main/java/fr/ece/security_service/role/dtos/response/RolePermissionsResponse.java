package fr.ece.security_service.role.dtos.response;

import java.util.List;
import java.util.UUID;

/**
 * Permissions associees a un role (SEC-F-003), exprimees par codes fonctionnels (tri deterministe).
 */
public record RolePermissionsResponse(UUID roleId, List<String> permissionCodes) {}

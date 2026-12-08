package fr.ece.security_service.role.dtos.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Demande de modification d'un role (SEC-F-001). Le code est immuable (identifiant fonctionnel) :
 * seuls le nom et la description sont modifiables.
 */
public record RoleUpdateRequest(
    @NotBlank @Size(max = 128) String name, @Size(max = 1024) String description) {}

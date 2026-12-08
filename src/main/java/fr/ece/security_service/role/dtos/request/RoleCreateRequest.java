package fr.ece.security_service.role.dtos.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Demande de creation d'un role (SEC-F-001). Le code est l'identifiant fonctionnel unique ; aucune
 * contrainte de format n'est imposee tant que la convention de nommage n'est pas arbitree (C3,
 * DEC-ALIGN-01).
 */
public record RoleCreateRequest(
    @NotBlank @Size(max = 128) String code,
    @NotBlank @Size(max = 128) String name,
    @Size(max = 1024) String description) {}

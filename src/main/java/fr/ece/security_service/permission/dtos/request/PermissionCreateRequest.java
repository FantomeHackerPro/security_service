package fr.ece.security_service.permission.dtos.request;

import fr.ece.security_service.permission.entities.PermissionCriticality;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Demande de creation d'une permission (SEC-F-002). Le code est l'identifiant fonctionnel unique.
 * Aucune contrainte de format n'est imposee sur le code tant que la convention de nommage n'est pas
 * arbitree (C3, DEC-ALIGN-01) : seule sa presence et sa taille sont validees.
 */
public record PermissionCreateRequest(
    @NotBlank @Size(max = 128) String code,
    @NotBlank @Size(max = 64) String domain,
    @NotBlank @Size(max = 64) String action,
    @Size(max = 128) String resource,
    @Size(max = 1024) String description,
    @NotNull PermissionCriticality criticality,
    boolean ownerOnly) {}

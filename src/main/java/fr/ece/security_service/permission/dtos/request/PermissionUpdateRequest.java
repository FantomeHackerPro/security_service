package fr.ece.security_service.permission.dtos.request;

import fr.ece.security_service.permission.entities.PermissionCriticality;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/**
 * Demande de modification d'une permission (SEC-F-002, SEC-F-019). Le code, le domaine et l'action
 * sont immuables apres creation (ils forment l'identite fonctionnelle referencee par les roles) ;
 * seuls la ressource, la description, la criticite et le marquage Owner-only sont modifiables.
 */
public record PermissionUpdateRequest(
    @Size(max = 128) String resource,
    @Size(max = 1024) String description,
    @NotNull PermissionCriticality criticality,
    boolean ownerOnly) {}

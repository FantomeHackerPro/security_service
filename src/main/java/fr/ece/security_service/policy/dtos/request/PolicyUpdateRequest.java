package fr.ece.security_service.policy.dtos.request;

import fr.ece.security_service.enums.ScopeType;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Demande de modification d'une politique (SEC-F-020). Le code est immuable (identifiant
 * fonctionnel) ; tous les autres champs d'administration sont modifiables.
 */
public record PolicyUpdateRequest(
    @NotBlank @Size(max = 128) String name,
    @Size(max = 1024) String description,
    @Size(max = 65535) String definition,
    @Min(-1000000) @Max(1000000) Integer priority,
    ScopeType scopeType,
    @Size(max = 128) String scopeId) {}

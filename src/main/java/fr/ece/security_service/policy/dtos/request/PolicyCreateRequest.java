package fr.ece.security_service.policy.dtos.request;

import fr.ece.security_service.enums.ScopeType;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Demande de creation d'une politique (SEC-F-020). Le code est l'identifiant fonctionnel unique.
 * {@code definition} est une regle opaque, conservee telle quelle (DEC-POLICY-01) ; {@code
 * scopeType} par defaut {@code PLATFORM} si absent ; {@code priority} par defaut {@code 0} si
 * absent.
 */
public record PolicyCreateRequest(
    @NotBlank @Size(max = 128) String code,
    @NotBlank @Size(max = 128) String name,
    @Size(max = 1024) String description,
    @Size(max = 65535) String definition,
    @Min(-1000000) @Max(1000000) Integer priority,
    ScopeType scopeType,
    @Size(max = 128) String scopeId) {}

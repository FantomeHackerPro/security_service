package fr.ece.security_service.assignment.dtos.request;

import fr.ece.security_service.enums.ScopeType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;

/**
 * Demande d'affectation d'un role a un acteur dans une portee. Le role est reference par son code
 * fonctionnel stable (resolu via {@code RoleService}). La portee est unique : {@code scopeId} doit
 * etre nul pour {@code PLATFORM}, renseigne sinon (le controle de coherence est fait par le
 * provider).
 */
public record RoleAssignmentCreateRequest(
    @NotBlank @Size(max = 128) String subjectId,
    @NotBlank @Size(max = 128) String roleCode,
    @NotNull ScopeType scopeType,
    @Size(max = 128) String scopeId,
    Instant validFrom,
    Instant validUntil) {}

package fr.ece.security_service.decision.dtos.request;

import fr.ece.security_service.enums.ScopeType;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;

/**
 * Demande de decision d'autorisation (SEC-F-006, PRD §9.1). Le service appelant (`clientService`)
 * n'est volontairement pas un champ du corps : il est derive du JWT valide (R18, `OPEN-SEC-07`). Le
 * contexte est minimal et fiable : aucun attribut non necessaire a la decision.
 */
@Schema(
    description =
        "Demande de decision d'autorisation (PRD §9.1). Le service appelant est derive du JWT,"
            + " jamais du corps.")
public record AuthorizationDecisionRequest(
    @Schema(
            description = "Identifiant stable de l'acteur (fourni par Identity Service)",
            example = "user-42")
        @NotBlank
        @Size(max = 128)
        String actorId,
    @Schema(
            description = "Code atomique de l'action demandee (catalogue de permissions)",
            example = "project.read")
        @NotBlank
        @Size(max = 128)
        String action,
    @Schema(description = "Type de la ressource visee", example = "project") @Size(max = 64)
        String resourceType,
    @Schema(description = "Identifiant de la ressource visee", example = "project-456")
        @Size(max = 128)
        String resourceId,
    @Schema(description = "Portee de la demande (defaut PLATFORM si absente)") ScopeType scopeType,
    @Schema(
            description =
                "Identifiant de portee (obligatoire pour ORGANIZATION/PROJECT, interdit pour"
                    + " PLATFORM)",
            example = "org-7")
        @Size(max = 128)
        String scopeId,
    @Schema(description = "Contexte fiable complementaire (facultatif)")
        Map<String, String> context) {}

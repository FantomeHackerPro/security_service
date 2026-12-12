package fr.ece.security_service.decision.dtos.response;

import fr.ece.security_service.enums.Decision;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/**
 * Resultat d'une decision d'autorisation: decision {@code ALLOW}/{@code DENY}, identifiant de
 * decision, code de motif stable, empreinte des politiques evaluees, horodatage et identifiant de
 * correlation propage.
 */
@Schema(description = "Resultat d'une decision d'autorisation")
public record AuthorizationDecisionResponse(
    @Schema(description = "Decision deterministe : ALLOW ou DENY") Decision decision,
    @Schema(description = "Identifiant unique de la decision (tracabilite audit)")
        String decisionId,
    @Schema(
            description =
                "Code de motif stable (ALLOWED, MISSING_PERMISSION, UNKNOWN_ACTION,"
                    + " INCOHERENT_SCOPE, ACCOUNT_INACTIVE, ACCOUNT_STATUS_UNAVAILABLE)",
            example = "ALLOWED")
        String reasonCode,
    @Schema(description = "Empreinte des politiques evaluees (null si aucune)")
        String policyVersion,
    @Schema(description = "Horodatage de l'evaluation (UTC)") Instant evaluatedAt,
    @Schema(description = "Identifiant de correlation propage") String correlationId) {}

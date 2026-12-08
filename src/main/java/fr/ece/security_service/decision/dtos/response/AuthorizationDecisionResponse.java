package fr.ece.security_service.decision.dtos.response;

import fr.ece.security_service.enums.Decision;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/**
 * Resultat d'une decision d'autorisation (SEC-F-006, SEC-F-017, PRD §9.2) : resultat
 * `ALLOW`/`DENY`, identifiant de decision (audit/correlation), code de motif stable, version de
 * politique evaluee (nulle au MVP, S6), horodatage et identifiant de correlation propage.
 */
@Schema(description = "Resultat d'une decision d'autorisation (PRD §9.2)")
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
    @Schema(description = "Version de politique evaluee (null au MVP, DEC-POLICY-02)")
        String policyVersion,
    @Schema(description = "Horodatage de l'evaluation (UTC)") Instant evaluatedAt,
    @Schema(description = "Identifiant de correlation propage (R29)") String correlationId) {}

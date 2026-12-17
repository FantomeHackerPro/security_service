package fr.ece.security_service.context.dtos.response;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;

/**
 * Contexte d'authentification courant derive exclusivement d'un access token valide : sujet,
 * emetteur et autorites transversales utiles au frontend. Aucun token brut ni donnee personnelle
 * superflue n'est expose (SEC-M03, R33).
 */
@Schema(description = "Contexte authentifie courant (issuer, subject, autorites)")
public record AuthenticatedContextResponse(
    @Schema(description = "Sujet du token valide (claim sub)", example = "kc-sub-fictif")
        String subject,
    @Schema(
            description = "Emetteur du token valide (claim iss)",
            example = "http://localhost:8080/realms/aspen")
        String issuer,
    @Schema(description = "Autorites transversales derivees du token (codes de permission, scopes)")
        List<String> authorities) {}

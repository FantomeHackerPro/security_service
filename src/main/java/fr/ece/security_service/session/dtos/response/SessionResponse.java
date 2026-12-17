package fr.ece.security_service.session.dtos.response;

import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/** Vue minimale d'une session Keycloak de l'utilisateur authentifie (divulgation limitee). */
@Schema(description = "Session Keycloak de l'utilisateur authentifie")
public record SessionResponse(
    @Schema(description = "Identifiant de session Keycloak") String id,
    @Schema(description = "Adresse IP d'origine") String ipAddress,
    @Schema(description = "Debut de session") Instant start,
    @Schema(description = "Dernier acces") Instant lastAccess) {}

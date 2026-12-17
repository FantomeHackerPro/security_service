package fr.ece.security_service.integration.keycloak;

import java.time.Instant;

/**
 * Vue minimale d'une session Keycloak (divulgation limitee): identifiant, adresse IP, debut et
 * dernier acces. Aucune donnee d'authentification (token, refresh) n'est transportee.
 */
public record KeycloakSessionRecord(
    String id, String ipAddress, Instant start, Instant lastAccess) {}

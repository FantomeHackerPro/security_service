package fr.ece.security_service.integration.keycloak;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Parametres de l'integration sortante vers l'API Admin Keycloak (sessions de l'utilisateur) : URL
 * de base, endpoint token {@code client_credentials}, realm et identifiants du client technique.
 * Secrets externalises, jamais en dur. Sans configuration complete (token-uri et identifiants),
 * l'acces aux sessions est indisponible: refus explicite, jamais d'autorisation par defaut.
 */
@ConfigurationProperties(prefix = "security.keycloak.admin")
public record KeycloakAdminProperties(
    String baseUrl,
    String tokenUri,
    String realm,
    String clientId,
    String clientSecret,
    Duration connectTimeout,
    Duration readTimeout) {

  public KeycloakAdminProperties {
    realm = (realm != null && !realm.isBlank()) ? realm : "aspen";
    connectTimeout = connectTimeout != null ? connectTimeout : Duration.ofSeconds(2);
    readTimeout = readTimeout != null ? readTimeout : Duration.ofSeconds(5);
  }
}
